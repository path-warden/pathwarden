//! Authenticated, bounded HTTP/1 forwarding. Hyper owns parsing and decoded body framing.

use async_trait::async_trait;
use bytes::Bytes;
use http::{
    header::{self, HeaderMap, HeaderName, HeaderValue},
    Method, Request, Response, StatusCode, Uri,
};
use http_body_util::Limited;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::Mutex;
use pin_project_lite::pin_project;
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use pw_session::app::{AppAssertion, AppAssertionProvider};
use pw_session::guard::{SessionGuard, SessionRuntime};
use rustls::pki_types::ServerName;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, Sleep},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

pub const JWT_HEADER: &str = "pathward-jwt-assertion";
pub const DEFAULT_MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type HttpOwner = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

pub trait HttpStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> HttpStream for T {}

/// Direct destinations receive the assertion header. A forwarded destination instead carries
/// the assertion in authenticated control metadata and retains its independently guarded owner.
pub enum HttpConnection {
    Direct(Box<dyn HttpStream>, AppAssertion),
    Forwarded {
        stream: Box<dyn HttpStream>,
        owner: HttpOwner,
    },
}

#[async_trait]
pub trait HttpConnector: Send + Sync {
    async fn connect(&self, assertion: AppAssertion) -> Result<HttpConnection>;
}

/// A reusable outbound connector for an explicitly configured HTTP(S) upstream.
///
/// URI parsing, hostname validation, and TLS trust configuration happen once at startup.
/// Each request only opens a TCP socket and, for HTTPS, performs the configured TLS handshake.
pub struct UpstreamConnector {
    address: String,
    scheme: &'static str,
    hostname: String,
    tls: Option<(TlsConnector, ServerName<'static>)>,
}

impl UpstreamConnector {
    pub fn new(uri: &str, ca_pems: &[String]) -> Result<Self> {
        let uri = parse_upstream(uri)?;
        let authority = uri
            .authority()
            .ok_or_else(|| Error::bad_parameter("missing upstream authority"))?;
        let scheme = match uri.scheme_str() {
            Some("http") => "http",
            Some("https") => "https",
            _ => {
                return Err(Error::bad_parameter(
                    "HTTP upstream requires HTTP(S) scheme",
                ))
            }
        };
        let hostname = authority.host().to_owned();
        let tls = if scheme == "https" {
            let server_host = hostname
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(&hostname);
            let server_name = ServerName::try_from(server_host.to_owned()).map_err(|error| {
                Error::bad_parameter(format!("invalid HTTPS hostname: {error}"))
            })?;
            let config = pw_tls::client_config(ca_pems, None, &[]).map_err(|error| {
                Error::bad_parameter(format!("HTTPS trust configuration: {error}"))
            })?;
            Some((TlsConnector::from(Arc::new(config)), server_name))
        } else {
            None
        };
        let address = upstream_address(authority, scheme);
        Ok(Self {
            address,
            scheme,
            hostname,
            tls,
        })
    }

    /// Derive a connector for a URI whose authority may have a rewritten port.
    ///
    /// Trust roots and the verified server identity remain those compiled by `new`; changing
    /// scheme or hostname is rejected so a cached connector cannot be downgraded or redirected.
    pub fn with_uri(&self, uri: &str) -> Result<Self> {
        let uri = parse_upstream(uri)?;
        let authority = uri
            .authority()
            .ok_or_else(|| Error::bad_parameter("missing upstream authority"))?;
        if uri.scheme_str() != Some(self.scheme) || authority.host() != self.hostname {
            return Err(Error::access_denied(
                "upstream connector URI scheme or hostname mismatch",
            ));
        }
        Ok(Self {
            address: upstream_address(authority, self.scheme),
            scheme: self.scheme,
            hostname: self.hostname.clone(),
            tls: self.tls.clone(),
        })
    }
}

fn upstream_address(authority: &http::uri::Authority, scheme: &str) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    if authority.port_u16().is_some() {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    }
}

#[async_trait]
impl HttpConnector for UpstreamConnector {
    async fn connect(&self, assertion: AppAssertion) -> Result<HttpConnection> {
        let stream = TcpStream::connect(&self.address)
            .await
            .map_err(Error::unavailable)?;
        let stream: Box<dyn HttpStream> = match &self.tls {
            Some((connector, server_name)) => {
                let tls = connector
                    .connect(server_name.clone(), stream)
                    .await
                    .map_err(pw_tls::transport_error)?;
                Box::new(tls)
            }
            None => Box::new(stream),
        };
        Ok(HttpConnection::Direct(stream, assertion))
    }
}

#[derive(Clone, Copy)]
struct Limits {
    body: u64,
    header: Duration,
    connect: Duration,
    response_head: Duration,
    idle: Duration,
    request: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            body: DEFAULT_MAX_BODY_BYTES,
            header: Duration::from_secs(10),
            connect: Duration::from_secs(10),
            response_head: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            request: Duration::from_secs(15 * 60),
        }
    }
}

pub struct HttpProxy {
    upstream: Uri,
    assertions: Arc<dyn AppAssertionProvider>,
    connector: Arc<dyn HttpConnector>,
    limits: Limits,
    keep_alive: bool,
}
impl HttpProxy {
    pub fn new(
        upstream: &str,
        assertions: Arc<dyn AppAssertionProvider>,
        connector: Arc<dyn HttpConnector>,
    ) -> Result<Self> {
        Ok(Self {
            upstream: parse_upstream(upstream)?,
            assertions,
            connector,
            limits: Limits::default(),
            keep_alive: true,
        })
    }

    pub fn with_body_limit(mut self, bytes: u64) -> Result<Self> {
        if bytes == 0 || usize::try_from(bytes).is_err() {
            return Err(Error::bad_parameter(
                "HTTP body limit must be positive and addressable",
            ));
        }
        self.limits.body = bytes;
        Ok(self)
    }

    pub fn single_request(mut self) -> Self {
        self.keep_alive = false;
        self
    }

    pub async fn serve<D: HttpStream + 'static>(
        self,
        runtime: &SessionRuntime,
        guard: SessionGuard,
        downstream: D,
    ) -> Result<()> {
        let stop = Arc::new(ConnectionState {
            stop: guard.cancellation_token().child_token(),
            error: Mutex::new(None),
        });
        let (workers, receiver) = mpsc::channel(2);
        let supervisor = runtime.spawn(supervise(receiver, stop.clone()));
        let scope = Scope {
            context: guard.context().clone(),
            expiry: guard.expires_at(),
            stop: stop.clone(),
            workers,
        };
        let cleanup_stop = stop.clone();
        guard
            .with_cleanup(async move {
                cleanup_stop.stop.cancel();
                supervisor
                    .await
                    .map_err(|error| Error::unavailable(format!("HTTP owner exited: {error}")))?
            })
            .run_until_cancelled(self.run(downstream, scope))
            .await
    }

    async fn run<D: HttpStream + 'static>(self, downstream: D, scope: Scope) -> Result<()> {
        let stop = scope.stop.clone();
        let limits = self.limits;
        let keep_alive = self.keep_alive;
        let proxy = Arc::new(self);
        let service = service_fn(move |request| {
            let proxy = proxy.clone();
            let scope = scope.clone();
            async move { proxy.request(request, scope).await }
        });
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(limits.header)
            .max_buf_size(MAX_HEADERS)
            .reject_ambiguous_framing(true)
            .keep_alive(keep_alive);
        let connection =
            builder.serve_connection(TokioIo::new(IdleIo::new(downstream, limits.idle)), service);
        tokio::select! {
            biased;
            _ = stop.stop.cancelled() => Err(stop.take_error()),
            result = connection => result.map_err(Error::unavailable),
        }
    }

    async fn request(
        &self,
        mut request: Request<Incoming>,
        scope: Scope,
    ) -> Result<Response<GuardedBody<Limited<Incoming>>>> {
        if scope.stop.stop.is_cancelled() || SystemTime::now() >= scope.expiry {
            return Err(Error::access_denied("HTTP session authority ended"));
        }
        if request.method() == Method::CONNECT || request.headers().contains_key(header::UPGRADE) {
            return Err(Error::bad_parameter(
                "HTTP upgrades and CONNECT are not supported",
            ));
        }
        check_framing(request.headers(), false, self.limits.body)?;
        strip_hop_headers(request.headers_mut())?;
        let reserved_names: Vec<_> = request
            .headers()
            .keys()
            .filter(|name| reserved(name))
            .cloned()
            .collect();
        for name in reserved_names {
            request.headers_mut().remove(name);
        }
        let authority = self
            .upstream
            .authority()
            .ok_or_else(|| Error::bad_parameter("missing upstream authority"))?;
        request.headers_mut().insert(
            header::HOST,
            HeaderValue::from_str(authority.as_str()).map_err(Error::bad_parameter)?,
        );
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str());
        *request.uri_mut() = path.parse().map_err(Error::bad_parameter)?;
        let head_bytes = request
            .uri()
            .path_and_query()
            .map_or(1, |path| path.as_str().len())
            + request.method().as_str().len()
            + 16;
        check_header_size(request.headers(), head_bytes)?;

        let state = Arc::new(RequestState {
            connection: scope.stop.clone(),
            upload_done: CancellationToken::new(),
            response_done: CancellationToken::new(),
        });
        let deadline = Instant::now()
            .checked_add(self.limits.request)
            .ok_or_else(|| Error::bad_parameter("HTTP request deadline exceeds clock range"))?;
        let timer_state = state.clone();
        scope.spawn(Box::pin(async move {
            tokio::select! {
                _ = timer_state.connection.stop.cancelled() => Ok(()),
                _ = async { timer_state.upload_done.cancelled().await; timer_state.response_done.cancelled().await; } => Ok(()),
                _ = tokio::time::sleep_until(deadline) => Err(Error::unavailable("HTTP request deadline exceeded")),
            }
        })).await?;
        let assertion = self.assertions.issue().await?;
        assertion.validate(&scope.context, scope.expiry)?;
        let remaining = assertion
            .expires_at
            .duration_since(SystemTime::now())
            .map_err(|_| Error::access_denied("HTTP assertion expired"))?;
        let assertion_deadline = Instant::now()
            .checked_add(remaining)
            .ok_or_else(|| Error::access_denied("HTTP assertion deadline exceeds clock range"))?;
        let expiry_state = state.clone();
        scope.spawn(Box::pin(async move {
            tokio::select! {
                _ = expiry_state.connection.stop.cancelled() => Ok(()),
                _ = async { expiry_state.upload_done.cancelled().await; expiry_state.response_done.cancelled().await; } => Ok(()),
                _ = tokio::time::sleep_until(assertion_deadline) => Err(Error::access_denied("HTTP assertion expired")),
            }
        })).await?;
        let connection =
            tokio::time::timeout(self.limits.connect, self.connector.connect(assertion))
                .await
                .map_err(|_| Error::unavailable("HTTP upstream connect deadline exceeded"))??;
        let stream = match connection {
            HttpConnection::Direct(stream, assertion) => {
                install_assertion(request.headers_mut(), assertion)?;
                stream
            }
            HttpConnection::Forwarded { stream, owner } => {
                scope.spawn(owner).await?;
                stream
            }
        };
        check_header_size(request.headers(), head_bytes)?;
        let method = request.method().clone();
        let body_limit = usize::try_from(self.limits.body).map_err(Error::bad_parameter)?;
        let request = request.map(|body| {
            GuardedBody::new(Limited::new(body, body_limit), state.clone(), Side::Upload)
        });
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(MAX_HEADERS);
        let (mut sender, connection) = builder
            .handshake(TokioIo::new(IdleIo::new(stream, self.limits.idle)))
            .await
            .map_err(Error::unavailable)?;
        let driver_stop = scope.stop.clone();
        scope
            .spawn(Box::pin(async move {
                tokio::select! {
                    _ = driver_stop.stop.cancelled() => Ok(()),
                    result = connection => result.map_err(Error::unavailable),
                }
            }))
            .await?;
        // A valid streaming upload can exceed 30 seconds. The response-head clock starts when
        // its decoded request body is exhausted; the total and idle clocks remain active throughout.
        let head_deadline = async {
            state.upload_done.cancelled().await;
            tokio::time::sleep(self.limits.response_head).await;
        };
        let mut response = tokio::select! {
            response = sender.send_request(request) => response.map_err(Error::unavailable)?,
            _ = head_deadline => return Err(Error::unavailable("HTTP response head deadline exceeded")),
        };
        // No upstream pool: dropping the sender lets the driver exit after this body finishes.
        drop(sender);
        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            || response.headers().contains_key(header::UPGRADE)
        {
            return Err(Error::bad_parameter("upstream HTTP upgrade is unsupported"));
        }
        let no_body = method == Method::HEAD
            || response.status() == StatusCode::NO_CONTENT
            || response.status() == StatusCode::NOT_MODIFIED
            || response.status().is_informational();
        let framing = check_framing(response.headers(), no_body, self.limits.body)?;
        if !no_body && !framing {
            return Err(Error::bad_parameter(
                "close-delimited upstream response is unsupported",
            ));
        }
        strip_hop_headers(response.headers_mut())?;
        check_header_size(response.headers(), 32)?;
        Ok(response
            .map(|body| GuardedBody::new(Limited::new(body, body_limit), state, Side::Response)))
    }
}

fn parse_upstream(value: &str) -> Result<Uri> {
    let uri: Uri = value.parse().map_err(Error::bad_parameter)?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri
            .authority()
            .is_none_or(|authority| authority.as_str().contains('@'))
    {
        return Err(Error::bad_parameter(
            "HTTP upstream requires an HTTP(S) authority without userinfo",
        ));
    }
    Ok(uri)
}

fn check_framing(headers: &HeaderMap, no_body: bool, limit: u64) -> Result<bool> {
    if headers.contains_key(header::TRAILER) {
        return Err(Error::bad_parameter("HTTP trailers are unsupported"));
    }
    let mut length = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        for part in value.to_str().map_err(Error::bad_parameter)?.split(',') {
            let part = part.trim();
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Error::bad_parameter("invalid Content-Length"));
            }
            let parsed: u64 = part.parse().map_err(Error::bad_parameter)?;
            if length.is_some() {
                return Err(Error::bad_parameter("duplicate Content-Length"));
            }
            length = Some(parsed);
        }
    }
    let mut chunked = false;
    for value in headers.get_all(header::TRANSFER_ENCODING) {
        if length.is_some() || chunked || !value.as_bytes().eq_ignore_ascii_case(b"chunked") {
            return Err(Error::bad_parameter(
                "ambiguous or unsupported Transfer-Encoding",
            ));
        }
        chunked = true;
    }
    if !no_body && length.is_some_and(|length| length > limit) {
        return Err(Error::bad_parameter("HTTP body exceeds configured limit"));
    }
    Ok(chunked || length.is_some())
}

fn connection_tokens(headers: &HeaderMap) -> Result<Vec<HeaderName>> {
    let mut names = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for name in value.to_str().map_err(Error::bad_parameter)?.split(',') {
            let name =
                HeaderName::from_bytes(name.trim().as_bytes()).map_err(Error::bad_parameter)?;
            if name == header::CONTENT_LENGTH
                || name == header::TRANSFER_ENCODING
                || name == header::HOST
                || name == header::UPGRADE
            {
                return Err(Error::bad_parameter(
                    "Connection nominates a framing, routing, or upgrade field",
                ));
            }
            names.push(name);
        }
    }
    Ok(names)
}
fn strip_hop_headers(headers: &mut HeaderMap) -> Result<()> {
    for name in connection_tokens(headers)? {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
    ] {
        headers.remove(name);
    }
    Ok(())
}
fn reserved(name: &HeaderName) -> bool {
    name == JWT_HEADER
        || name.as_str().starts_with("x-forwarded-")
        || matches!(
            name.as_str(),
            "forwarded" | "x-pathward-verified-cert" | "x-pathward-client-ip"
        )
}
fn install_assertion(headers: &mut HeaderMap, assertion: AppAssertion) -> Result<()> {
    headers.insert(
        JWT_HEADER,
        HeaderValue::try_from(assertion.token).map_err(Error::bad_parameter)?,
    );
    headers.insert(
        "x-forwarded-user",
        HeaderValue::try_from(assertion.username).map_err(Error::bad_parameter)?,
    );
    headers.insert(
        "x-forwarded-host",
        HeaderValue::try_from(assertion.route.name).map_err(Error::bad_parameter)?,
    );
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if let Some(ip) = assertion.source_ip {
        headers.insert(
            "x-forwarded-for",
            HeaderValue::try_from(ip.to_string()).map_err(Error::bad_parameter)?,
        );
    }
    Ok(())
}
fn check_header_size(headers: &HeaderMap, mut bytes: usize) -> Result<()> {
    for (name, value) in headers {
        bytes = bytes
            .checked_add(name.as_str().len() + value.len() + 4)
            .ok_or_else(|| Error::bad_parameter("HTTP head length overflow"))?;
        if bytes > MAX_HEADERS {
            return Err(Error::bad_parameter("HTTP head exceeds 64 KiB"));
        }
    }
    Ok(())
}

struct ConnectionState {
    stop: CancellationToken,
    error: Mutex<Option<Error>>,
}
impl ConnectionState {
    fn fail(&self, error: Error) {
        let mut slot = self.error.lock();
        if slot.is_none() {
            *slot = Some(error);
        }
        self.stop.cancel();
    }
    fn take_error(&self) -> Error {
        self.error
            .lock()
            .take()
            .unwrap_or_else(|| Error::unavailable("HTTP connection authority ended"))
    }
}
#[derive(Clone)]
struct Scope {
    context: AuthContext,
    expiry: SystemTime,
    stop: Arc<ConnectionState>,
    workers: mpsc::Sender<HttpOwner>,
}
impl Scope {
    async fn spawn(&self, worker: HttpOwner) -> Result<()> {
        self.workers
            .send(worker)
            .await
            .map_err(|_| Error::unavailable("HTTP owner stopped"))
    }
}
async fn supervise(
    mut receiver: mpsc::Receiver<HttpOwner>,
    state: Arc<ConnectionState>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    let mut panic = None;
    loop {
        tokio::select! {
            biased;
            _ = state.stop.cancelled() => break,
            task = tasks.join_next(), if !tasks.is_empty() => {
                match task {
                    Some(Ok(Err(error))) => state.fail(error),
                    Some(Err(error)) => { state.fail(Error::unavailable(format!("HTTP worker exited: {error}"))); panic = Some(error); }
                    _ => {}
                }
            }
            worker = receiver.recv() => match worker { Some(worker) => { tasks.spawn(worker); }, None => break },
        }
    }
    receiver.close();
    state.stop.cancel();
    while let Some(worker) = receiver.recv().await {
        tasks.spawn(worker);
    }
    // Drivers observe stop and release their sockets; forwarded owners finish their own guarded
    // STOP/ACK protocol. Never abort-and-forget children when a downstream worker is cancelled.
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Err(error)) => state.fail(error),
            Err(error) => panic = Some(error),
            Ok(Ok(())) => {}
        }
    }
    match panic {
        Some(error) => Err(Error::unavailable(format!(
            "HTTP worker cleanup failed: {error}"
        ))),
        None => Ok(()),
    }
}

#[derive(Clone, Copy)]
enum Side {
    Upload,
    Response,
}
struct RequestState {
    connection: Arc<ConnectionState>,
    upload_done: CancellationToken,
    response_done: CancellationToken,
}
impl RequestState {
    fn complete(&self, side: Side) {
        match side {
            Side::Upload => self.upload_done.cancel(),
            Side::Response => self.response_done.cancel(),
        }
    }
}
pin_project! {
    struct GuardedBody<B> {
        #[pin]
        inner: B,
        state: Arc<RequestState>,
        side: Side,
        complete: bool,
    }
    impl<B> PinnedDrop for GuardedBody<B> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if !*this.complete {
                this.state.connection.fail(Error::unavailable("HTTP body ended before framing completed"));
            }
        }
    }
}
impl<B: Body> GuardedBody<B> {
    fn new(inner: B, state: Arc<RequestState>, side: Side) -> Self {
        let complete = inner.is_end_stream();
        if complete {
            state.complete(side);
        }
        Self {
            inner,
            state,
            side,
            complete,
        }
    }
}
impl<B> Body for GuardedBody<B>
where
    B: Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, BoxError>>> {
        let mut this = self.project();
        if this.state.connection.stop.is_cancelled() {
            return Poll::Ready(Some(Err(Box::new(Error::unavailable(
                "HTTP body cancelled",
            )))));
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {
                this.state
                    .connection
                    .fail(Error::bad_parameter("HTTP trailers are unsupported"));
                Poll::Ready(Some(Err(Box::new(Error::bad_parameter(
                    "HTTP trailers are unsupported",
                )))))
            }
            Poll::Ready(Some(Err(error))) => {
                this.state
                    .connection
                    .fail(Error::unavailable("HTTP body framing or size violation"));
                Poll::Ready(Some(Err(error.into())))
            }
            Poll::Ready(frame) => {
                if frame.is_none() || this.inner.is_end_stream() {
                    *this.complete = true;
                    this.state.complete(*this.side);
                }
                Poll::Ready(frame.map(|result| result.map_err(Into::into)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.complete
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    struct IdleIo<T> {
        #[pin]
        inner: T,
        // Hyper's I/O is Unpin; the timer remains pinned independently of the socket wrapper.
        idle: Pin<Box<Sleep>>,
        timeout: Duration,
    }
}
impl<T> IdleIo<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            idle: Box::pin(tokio::time::sleep(timeout)),
            timeout,
        }
    }
}
fn idle_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "HTTP idle deadline exceeded")
}
impl<T: AsyncRead> AsyncRead for IdleIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        let before = buffer.filled().len();
        match this.inner.poll_read(cx, buffer) {
            Poll::Ready(result) => {
                if result.is_ok() && buffer.filled().len() > before {
                    this.idle.as_mut().reset(Instant::now() + *this.timeout);
                }
                Poll::Ready(result)
            }
            Poll::Pending => match this.idle.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(idle_error())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}
impl<T: AsyncWrite> AsyncWrite for IdleIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        match this.inner.poll_write(cx, data) {
            Poll::Ready(result) => {
                if result.as_ref().is_ok_and(|count| *count > 0) {
                    this.idle.as_mut().reset(Instant::now() + *this.timeout);
                }
                Poll::Ready(result)
            }
            Poll::Pending => match this.idle.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(idle_error())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.project();
        match this.inner.poll_flush(cx) {
            Poll::Pending => match this.idle.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(idle_error())),
                Poll::Pending => Poll::Pending,
            },
            ready => ready,
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.project();
        match this.inner.poll_shutdown(cx) {
            Poll::Pending => match this.idle.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(idle_error())),
                Poll::Pending => Poll::Pending,
            },
            ready => ready,
        }
    }
}

#[cfg(test)]
mod tests;
