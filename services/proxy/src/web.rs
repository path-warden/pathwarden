//! Browser web UI + OIDC SSO handler (design.md §3.10; Requirement 13, 14, 16).
//!
//! Serves the embedded login portal for the `h2`/`http/1.1` ALPN and drives the OIDC
//! authorization-code flow:
//! - `GET /web/sso/oidc/<name>/login` → 302 to the IdP authorization endpoint.
//! - `GET /web/sso/oidc/<name>/callback?code=…` → exchange the code, verify the ID token, map
//!   claims to roles ([`pw_sso`]), then set a session cookie and redirect to the portal.
//!
//! This is a minimal HTTP/1.1 responder over the terminated TLS stream. The CSRF `state`/`nonce` are
//! placeholders here; production stores+verifies them via the auth backend, and the session cookie
//! carries a real web-session token issued by the auth `DirectAuthClient`.

use pw_errs::{Error, Result};
use pw_sso::oidc::{self, OidcEndpoints};
use pw_sso::ClaimMapping;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const LOGIN_HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>pathwarden — sign in</title></head><body style="font-family:sans-serif;max-width:24rem;margin:4rem auto">
<h1>pathwarden</h1>
<form method="post" action="/web/login">
  <p><input name="username" placeholder="username" style="width:100%"></p>
  <p><input name="password" type="password" placeholder="password" style="width:100%"></p>
  <p><button type="submit">Sign in</button></p>
</form>
<p><a href="/web/sso/oidc/default/login">Sign in with SSO</a></p>
</body></html>"#;

const PORTAL_HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>pathwarden — applications</title></head><body style="font-family:sans-serif;max-width:32rem;margin:4rem auto">
<h1>Your applications</h1>
<p>Applications you are authorized to access appear here. Each links to
<code>https://&lt;app&gt;.&lt;cluster-domain&gt;/</code>.</p>
<p><a href="/web/logout">Log out</a></p>
</body></html>"#;

/// A configured OIDC SSO connector and the proxy-side flow it drives.
#[derive(Debug, Clone)]
pub struct OidcConnector {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
    pub endpoints: OidcEndpoints,
    /// Claim that names the user (e.g. `sub` or `email`).
    pub username_claim: String,
    /// Claim whose values map to roles (e.g. `groups`).
    pub claim_key: String,
    pub claim_mappings: Vec<ClaimMapping>,
}

impl OidcConnector {
    /// Build the IdP redirect URL for the login step.
    pub fn login_redirect(&self, state: &str, nonce: &str) -> String {
        oidc::authorization_url(
            &self.endpoints.authorization_endpoint,
            &self.client_id,
            &self.redirect_uri,
            &self.scopes,
            state,
            nonce,
        )
    }

    /// Exchange `code`, verify the ID token, and resolve `(username, roles)`.
    pub async fn handle_callback(&self, code: &str) -> Result<(String, Vec<String>)> {
        let id_token = oidc::exchange_code(
            &self.endpoints.token_endpoint,
            &self.client_id,
            &self.client_secret,
            code,
            &self.redirect_uri,
        )
        .await?;
        let jwks = oidc::fetch_jwks(&self.endpoints.jwks_uri).await?;
        let claims = oidc::verify_id_token(
            &id_token,
            &jwks,
            &self.issuer,
            std::slice::from_ref(&self.client_id),
        )?;
        let username = claims
            .get(&self.username_claim)
            .and_then(|x| x.as_str())
            .map(String::from)
            .ok_or_else(|| Error::access_denied("id token missing username claim"))?;
        let traits = oidc::claims_to_traits(&claims);
        let roles = pw_sso::map_roles(&self.claim_mappings, &traits, &self.claim_key);
        Ok((username, roles))
    }
}

/// An HTTP response to write back.
struct Response {
    status: &'static str,
    content_type: &'static str,
    location: Option<String>,
    set_cookie: Option<String>,
    body: String,
}

impl Response {
    fn html(status: &'static str, body: String) -> Self {
        Response {
            status,
            content_type: "text/html",
            location: None,
            set_cookie: None,
            body,
        }
    }
    fn text(status: &'static str, body: &str) -> Self {
        Response {
            status,
            content_type: "text/plain",
            location: None,
            set_cookie: None,
            body: body.to_string(),
        }
    }
    fn redirect(location: String, set_cookie: Option<String>) -> Self {
        Response {
            status: "302 Found",
            content_type: "text/plain",
            location: Some(location),
            set_cookie,
            body: String::new(),
        }
    }
}

/// Route a request (static pages + OIDC flow). OIDC routes need network I/O so this is async.
async fn handle(path: &str, connectors: &[OidcConnector]) -> Response {
    let (path_only, query) = path.split_once('?').unwrap_or((path, ""));

    if let Some(rest) = path_only.strip_prefix("/web/sso/oidc/") {
        if let Some(name) = rest.strip_suffix("/login") {
            return match connectors.iter().find(|c| c.name == name) {
                // state/nonce are placeholders; production generates+stores them for CSRF.
                Some(conn) => Response::redirect(conn.login_redirect("state", "nonce"), None),
                None => Response::text("404 Not Found", "unknown connector"),
            };
        }
        if let Some(name) = rest.strip_suffix("/callback") {
            return match connectors.iter().find(|c| c.name == name) {
                Some(conn) => {
                    let code = query_param(query, "code").unwrap_or_default();
                    match conn.handle_callback(&code).await {
                        Ok((user, _roles)) => Response::redirect(
                            "/web/".to_string(),
                            // Placeholder cookie; production sets a signed web-session token.
                            Some(format!("pathward_session={user}; HttpOnly; Path=/; SameSite=Lax")),
                        ),
                        Err(e) => {
                            tracing::debug!("oidc callback failed: {e}");
                            Response::text("403 Forbidden", "sso failed")
                        }
                    }
                }
                None => Response::text("404 Not Found", "unknown connector"),
            };
        }
    }

    match path_only {
        "/" | "/web" | "/web/login" => Response::html("200 OK", LOGIN_HTML.to_string()),
        "/web/" => Response::html("200 OK", PORTAL_HTML.to_string()),
        "/web/healthz" => Response::text("200 OK", "ok"),
        _ => Response::text("404 Not Found", "not found"),
    }
}

/// Extract a query-string parameter value (no decoding beyond `+`→space).
fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(v.replace('+', " "))
        } else {
            None
        }
    })
}

/// Whether a request path belongs to the admin console (API or SPA assets), so it is routed to the
/// axum `console` app rather than the bespoke login/OIDC responder.
fn is_console_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path);
    p.starts_with("/admin/v1") || p == "/web/admin" || p.starts_with("/web/admin/")
}

/// Serve one HTTP/1.1 request from the browser over the terminated TLS `stream`.
///
/// Login + OIDC routes are handled by the bespoke responder ([`handle`]); when an admin `console`
/// router is supplied and the path targets it (`/admin/v1/*` or `/web/admin/*`), the request is
/// bridged into that axum app instead (specs/admin-web-ui Task 12). Each response uses
/// `Connection: close` (one request per connection).
pub async fn serve_web<S>(
    mut stream: S,
    connectors: &[OidcConnector],
    console: Option<axum::Router>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| Error::unavailable(format!("web read: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            break;
        }
    }

    let text = String::from_utf8_lossy(&head);
    let mut request_parts = text
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace();
    let method = request_parts.next().unwrap_or("GET").to_string();
    let path = request_parts.next().unwrap_or("/").to_string();

    // Bridge admin-console requests into the axum app, reading the request body first.
    if let Some(router) = console {
        if is_console_path(&path) {
            let content_length = header_value(&text, "content-length")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                stream
                    .read_exact(&mut body)
                    .await
                    .map_err(|e| Error::unavailable(format!("web body read: {e}")))?;
            }
            return bridge_console(&mut stream, router, &method, &path, &text, body).await;
        }
    }

    let resp = handle(&path, connectors).await;

    let mut head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    if let Some(loc) = &resp.location {
        head.push_str(&format!("Location: {loc}\r\n"));
    }
    if let Some(cookie) = &resp.set_cookie {
        head.push_str(&format!("Set-Cookie: {cookie}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("web write: {e}")))?;
    stream
        .write_all(resp.body.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("web body: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("web flush: {e}")))?;
    Ok(())
}

/// Find a request header value (case-insensitive) in the raw request head.
fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

/// Parse request headers (everything after the request line) into name/value pairs.
fn parse_headers(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Bridge a console request into the axum `router` via a oneshot `tower` call, then write its
/// response back over the stream with `Connection: close`.
async fn bridge_console<S>(
    stream: &mut S,
    router: axum::Router,
    method: &str,
    path: &str,
    head: &str,
    body: Vec<u8>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tower::ServiceExt;

    let mut builder = http::Request::builder().method(method).uri(path);
    for (k, v) in parse_headers(head) {
        // Skip framing headers: the body is re-attached below (so the original `content-length` is
        // redundant) and `connection` is re-derived when writing the response.
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        builder = builder.header(k, v);
    }
    let req = builder
        .body(axum::body::Body::from(body))
        .map_err(|e| Error::internal(format!("console request build: {e}")))?;

    let resp = router
        .oneshot(req)
        .await
        .map_err(|e| Error::internal(format!("console route: {e}")))?;

    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .map_err(|e| Error::internal(format!("console body: {e}")))?;

    let reason = status.canonical_reason().unwrap_or("");
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status.as_u16(),
        reason,
        bytes.len()
    );
    for (name, value) in headers.iter() {
        // Content-Length/Connection are set above; skip any from the app to avoid duplicates.
        if name == http::header::CONTENT_LENGTH || name == http::header::CONNECTION {
            continue;
        }
        if let Ok(v) = value.to_str() {
            out.push_str(&format!("{}: {}\r\n", name.as_str(), v));
        }
    }
    out.push_str("\r\n");
    stream
        .write_all(out.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("console head write: {e}")))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| Error::unavailable(format!("console body write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("console flush: {e}")))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn connector(endpoints: OidcEndpoints) -> OidcConnector {
        OidcConnector {
            name: "default".into(),
            issuer: "https://idp.example.com".into(),
            client_id: "client-1".into(),
            client_secret: "secret".into(),
            redirect_uri: "https://proxy/web/sso/oidc/default/callback".into(),
            scopes: "openid email groups".into(),
            endpoints,
            username_claim: "sub".into(),
            claim_key: "groups".into(),
            claim_mappings: vec![ClaimMapping {
                claim: "groups".into(),
                value: "engineering".into(),
                roles: vec!["dev".into()],
            }],
        }
    }

    fn empty_endpoints() -> OidcEndpoints {
        OidcEndpoints {
            authorization_endpoint: "https://idp.example.com/authorize".into(),
            token_endpoint: "https://idp.example.com/token".into(),
            jwks_uri: "https://idp.example.com/jwks".into(),
        }
    }

    #[tokio::test]
    async fn console_path_bridges_to_axum_router() {
        // A minimal console app; serve_web must route /admin/v1/* into it.
        let console = axum::Router::new().route(
            "/admin/v1/ping",
            axum::routing::get(|| async { axum::Json(serde_json::json!({ "pong": true })) }),
        );
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let _ = serve_web(server, &[], Some(console)).await;
        });
        let mut client = client;
        client
            .write_all(b"GET /admin/v1/ping HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200"), "got: {text}");
        assert!(text.contains("\"pong\":true"), "got: {text}");
    }

    #[tokio::test]
    async fn non_console_path_still_uses_bespoke_handler() {
        // Even with a console present, /web/login goes to the bespoke responder.
        let console = axum::Router::new();
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let _ = serve_web(server, &[], Some(console)).await;
        });
        let mut client = client;
        client
            .write_all(b"GET /web/login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("Sign in"), "got: {text}");
    }

    #[tokio::test]
    async fn serves_login_page() {
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let _ = serve_web(server, &[], None).await;
        });
        let mut client = client;
        client
            .write_all(b"GET /web/login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains("Sign in"));
    }

    #[tokio::test]
    async fn oidc_login_redirects_to_idp() {
        let connectors = vec![connector(empty_endpoints())];
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let _ = serve_web(server, &connectors, None).await;
        });
        let mut client = client;
        client
            .write_all(b"GET /web/sso/oidc/default/login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 302"));
        assert!(text.contains("Location: https://idp.example.com/authorize?response_type=code"));
    }

    #[tokio::test]
    async fn unknown_connector_404() {
        let (client, server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let _ = serve_web(server, &[], None).await;
        });
        let mut client = client;
        client
            .write_all(b"GET /web/sso/oidc/nope/login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn login_redirect_builds_authorization_url() {
        let conn = connector(empty_endpoints());
        let url = conn.login_redirect("st", "no");
        assert!(url.contains("client_id=client-1"));
        assert!(url.contains("state=st"));
    }

    #[test]
    fn query_param_extracts_code() {
        assert_eq!(query_param("code=abc&state=xyz", "code").as_deref(), Some("abc"));
        assert_eq!(query_param("state=xyz", "code"), None);
    }
}
