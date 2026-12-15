//! In-process HTTP bridge for the `pathward-auth` ALPN.

use async_trait::async_trait;
use pw_session::app::{AppAssertion, AppAssertionProvider};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Auth-backed provider for one admitted application session.
pub struct AppAssertionClient {
    client: Arc<pw_authclient::Client>,
}

impl AppAssertionClient {
    pub fn new(client: Arc<pw_authclient::Client>) -> Self {
        Self { client }
    }

    pub fn for_session(
        &self,
        guard: &pw_session::guard::SessionGuard,
    ) -> Result<Arc<dyn AppAssertionProvider>> {
        let context = guard.context();
        let certificate = context
            .certificate()
            .ok_or_else(|| Error::access_denied("application session certificate required"))?;
        if context.certificate_der().is_none() {
            return Err(Error::access_denied(
                "session certificate provenance mismatch",
            ));
        }
        let route = certificate
            .route_to_app
            .clone()
            .ok_or_else(|| Error::access_denied("application route required"))?;
        let expires_at = guard.expires_at().min(context.expires_at());
        if expires_at <= SystemTime::now() {
            return Err(Error::access_denied("application session expired"));
        }
        Ok(Arc::new(SessionAssertionProvider {
            client: self.client.clone(),
            context: context.clone(),
            session_id: guard.id().to_owned(),
            route,
            expires_at,
            sequence: AtomicU64::new(0),
            cancel: guard.cancellation_token(),
        }))
    }
}

struct SessionAssertionProvider {
    client: Arc<pw_authclient::Client>,
    context: pw_identity::AuthContext,
    session_id: String,
    route: pw_identity::RouteToApp,
    expires_at: SystemTime,
    sequence: AtomicU64,
    cancel: tokio_util::sync::CancellationToken,
}

#[derive(serde::Deserialize)]
struct JwtResponse {
    token: String,
    expires_at: u64,
}

#[async_trait]
impl AppAssertionProvider for SessionAssertionProvider {
    async fn issue(&self) -> Result<AppAssertion> {
        if self.cancel.is_cancelled() {
            return Err(Error::unavailable("application session cancelled"));
        }
        let remaining = self
            .expires_at
            .duration_since(SystemTime::now())
            .map_err(|_| Error::unavailable("application session expired"))?;
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let operation_id = format!("proxy-app-{}-{sequence}", self.session_id);
        let expiry = self
            .expires_at
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::access_denied("invalid session expiry"))?
            .as_secs();
        let body = serde_json::to_vec(&serde_json::json!({
            "user_der": self.context.certificate_der().ok_or_else(|| {
                Error::access_denied("application session certificate provenance unavailable")
            })?,
            "source_ip": self.context.source_ip(),
            "route_to_app": &self.route,
            "expires_at": expiry,
        }))
        .map_err(|error| Error::bad_parameter(format!("assertion encode: {error}")))?;
        let headers = [
            ("content-type", "application/json"),
            ("idempotency-key", operation_id.as_str()),
        ];
        let response = tokio::select! {
            _ = self.cancel.cancelled() => return Err(Error::unavailable("application session cancelled")),
            response = tokio::time::timeout(remaining, self.client.do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/jwt/app/proxy",
                &body,
                &headers,
            )) => response.map_err(|_| Error::unavailable("application session expired"))??,
        }
        .into_result()?;
        let response: JwtResponse = serde_json::from_slice(&response)
            .map_err(|error| Error::unavailable(format!("assertion response decode: {error}")))?;
        if response.token.is_empty() {
            return Err(Error::unavailable("Auth returned an empty assertion token"));
        }
        let token_expiry = SystemTime::UNIX_EPOCH + Duration::from_secs(response.expires_at);
        let assertion = AppAssertion {
            operation_id,
            token: response.token,
            username: self.context.identity().username.clone(),
            route: self.route.clone(),
            source_ip: self.context.source_ip(),
            expires_at: token_expiry,
        };
        assertion.validate(&self.context, self.expires_at)?;
        Ok(assertion)
    }
}

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use pw_errs::{Error, Result};
use pw_identity::{TransportContext, HEADER_CLIENT_IP, HEADER_VERIFIED_CERT};
use tokio::io::{AsyncRead, AsyncWrite};
use tower::ServiceExt;

/// Serve a terminated TLS auth connection through the real Auth router.
///
/// The transport context is inserted as request provenance. Reserved legacy headers are always
/// removed; they can never create or replace identity.
pub async fn handle_auth_conn<S>(
    client: S,
    auth_router: axum::Router,
    transport: TransportContext,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(client);
    let service = service_fn(move |mut req: Request<Incoming>| {
        let router = auth_router.clone();
        let transport = transport.clone();
        async move {
            req.headers_mut().remove(HEADER_VERIFIED_CERT);
            req.headers_mut().remove(HEADER_CLIENT_IP);
            req.extensions_mut().insert(transport);
            let (parts, body) = req.into_parts();
            let request = Request::from_parts(parts, axum::body::Body::new(body));
            let response = router.oneshot(request).await.map_err(|error| {
                tracing::debug!(%error, "auth route failed");
                Error::unavailable("auth route failed")
            });
            Ok::<Response<axum::body::Body>, std::convert::Infallible>(match response {
                Ok(response) => response,
                Err(error) => {
                    let mut response = Response::new(axum::body::Body::from(error.to_string()));
                    *response.status_mut() = error.http_status();
                    response
                }
            })
        }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .await
        .map_err(|error| Error::unavailable(format!("auth bridge: {error}")))
}
