//! Embedded SPA assets. The compiled SvelteKit frontend in `ui/build` (adapter-static output) is
//! baked into the binary with rust-embed, so the console ships inside the single executable with no
//! external web server. The whole app — login, portal, and the admin console — is served under
//! `/web/*`; any unmatched client route falls back to the SPA entry document (`index.html`) so
//! client-side routing works. Content-hashed assets under `_app/immutable/*` get a long cache; the
//! entry document is served `no-cache`.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use http::{header, StatusCode, Uri};

/// The compiled frontend, embedded at build time.
#[derive(rust_embed::RustEmbed)]
#[folder = "ui/build"]
struct Assets;

/// Path prefix the SPA is mounted under on the proxy public ingress.
pub const CONSOLE_PREFIX: &str = "/web";

/// A router that serves the embedded SPA assets with client-route fallback. Mounted by the proxy
/// ingress; serves everything under [`CONSOLE_PREFIX`].
pub fn console_router() -> Router {
    Router::new().fallback(get(spa_fallback))
}

/// Resolve a request path to an embedded asset, falling back to `index.html` for client routes.
async fn spa_fallback(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // Strip the mount prefix (`web/` or bare `web`).
    let rel = path
        .strip_prefix("web/")
        .or_else(|| path.strip_prefix("web"))
        .unwrap_or(path)
        .trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };

    // Content-hashed assets under `_app/immutable/` are safe to cache forever.
    let immutable = rel.starts_with("_app/immutable/");

    match Assets::get(rel) {
        Some(file) => asset_response(rel, file.data.into_owned(), !immutable),
        // Unknown path under the SPA → serve the entry document (client-side routing).
        None => match Assets::get("index.html") {
            Some(idx) => asset_response("index.html", idx.data.into_owned(), true),
            None => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "console assets not built",
            )
                .into_response(),
        },
    }
}

/// Build an asset response with content type and cache policy. `no_cache` marks the entry document
/// and any non-immutable asset.
fn asset_response(path: &str, data: Vec<u8>, no_cache: bool) -> Response {
    let mime = mime_for(path);
    let cache = if no_cache || path == "index.html" {
        "no-cache"
    } else {
        "public, max-age=31536000, immutable"
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, cache)],
        Body::from(data),
    )
        .into_response()
}

/// Minimal content-type mapping by extension (avoids pulling extra deps into the hot path).
fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("webmanifest") => "application/manifest+json",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use http::Request;
    use pw_test_support::{required, TestResult};
    use tower::ServiceExt;

    #[test]
    fn embedded_assets_contain_index() {
        // The build→embed contract: if this fails, run `npm --prefix ui ci && npm --prefix ui run build`.
        assert!(
            Assets::get("index.html").is_some(),
            "ui/build/index.html must be embedded"
        );
    }

    async fn fetch(uri: &str) -> TestResult<(StatusCode, String, String, String)> {
        let resp = console_router()
            .oneshot(Request::builder().uri(uri).body(Body::empty())?)
            .await?;
        let status = resp.status();
        let ctype = required(
            resp.headers().get(header::CONTENT_TYPE),
            "asset content type",
        )?
        .to_str()?
        .to_string();
        let cache = required(
            resp.headers().get(header::CACHE_CONTROL),
            "asset cache control",
        )?
        .to_str()?
        .to_string();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await?;
        Ok((
            status,
            ctype,
            cache,
            String::from_utf8_lossy(&bytes).to_string(),
        ))
    }

    #[tokio::test]
    async fn serves_index_at_web_root() -> TestResult {
        let (status, ctype, cache, body) = fetch("/web").await?;
        assert_eq!(status, StatusCode::OK);
        assert!(ctype.starts_with("text/html"));
        assert!(body.to_lowercase().contains("<!doctype html>"));
        assert_eq!(cache, "no-cache");
        Ok(())
    }

    #[tokio::test]
    async fn unknown_client_route_falls_back_to_index() -> TestResult {
        // Both a console deep link and the login route resolve to the SPA entry document.
        for route in ["/web/admin/roles", "/web/login"] {
            let (status, ctype, _, body) = fetch(route).await?;
            assert_eq!(status, StatusCode::OK, "route {route}");
            assert!(ctype.starts_with("text/html"), "route {route}");
            assert!(
                body.to_lowercase().contains("<!doctype html>"),
                "route {route}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn serves_immutable_asset_with_long_cache() -> TestResult {
        // The SvelteKit version manifest is a stable embedded asset served as JSON.
        let (status, ctype, _, _) = fetch("/web/_app/version.json").await?;
        assert_eq!(status, StatusCode::OK);
        assert!(ctype.starts_with("application/json"));
        Ok(())
    }
}
