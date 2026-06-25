//! Embedded SPA assets (Requirement 15). The compiled Svelte frontend in `ui/dist` is baked into the
//! binary with rust-embed, so the console ships inside the single executable with no external web
//! server. Assets are served under `/web/admin/*`; any unmatched client route falls back to
//! `index.html` so client-side routing works. Hashed asset files get a long cache; `index.html` is
//! served `no-cache`.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use http::{header, StatusCode, Uri};

/// The compiled frontend, embedded at build time.
#[derive(rust_embed::RustEmbed)]
#[folder = "ui/dist"]
struct Assets;

/// Path prefix the console is mounted under on the proxy public ingress.
pub const CONSOLE_PREFIX: &str = "/web/admin";

/// A router that serves the embedded console assets with SPA fallback. Mounted by the proxy ingress
/// under [`CONSOLE_PREFIX`].
pub fn console_router() -> Router {
    Router::new().fallback(get(spa_fallback))
}

/// Resolve a request path to an embedded asset, falling back to `index.html` for client routes.
async fn spa_fallback(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // Strip the mount prefix (`web/admin/` or bare `web/admin`).
    let rel = path
        .strip_prefix("web/admin/")
        .or_else(|| path.strip_prefix("web/admin"))
        .unwrap_or(path)
        .trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };

    match Assets::get(rel) {
        Some(file) => asset_response(rel, file.data.into_owned(), false),
        // Unknown path under the console → serve the SPA entry (client-side routing).
        None => match Assets::get("index.html") {
            Some(idx) => asset_response("index.html", idx.data.into_owned(), true),
            None => (StatusCode::NOT_FOUND, "console assets not built").into_response(),
        },
    }
}

/// Build an asset response with content type and cache policy.
fn asset_response(path: &str, data: Vec<u8>, no_cache: bool) -> Response {
    let mime = mime_for(path);
    let cache = if no_cache || path == "index.html" {
        "no-cache"
    } else {
        // Vite emits content-hashed filenames under assets/, safe to cache immutably.
        "public, max-age=31536000, immutable"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, cache),
        ],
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
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use http::Request;
    use tower::ServiceExt;

    #[test]
    fn embedded_assets_contain_index() {
        assert!(Assets::get("index.html").is_some(), "ui/dist/index.html must be embedded");
    }

    async fn fetch(uri: &str) -> (StatusCode, String, String) {
        let resp = console_router()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, ctype, String::from_utf8_lossy(&bytes).to_string())
    }

    #[tokio::test]
    async fn serves_index_at_root() {
        let (status, ctype, body) = fetch("/web/admin").await;
        assert_eq!(status, StatusCode::OK);
        assert!(ctype.starts_with("text/html"));
        assert!(body.contains("<!doctype html>") || body.contains("<!DOCTYPE html>"));
    }

    #[tokio::test]
    async fn unknown_client_route_falls_back_to_index() {
        let (status, ctype, body) = fetch("/web/admin/roles").await;
        assert_eq!(status, StatusCode::OK);
        assert!(ctype.starts_with("text/html"));
        assert!(body.to_lowercase().contains("<!doctype html>"));
    }

    #[tokio::test]
    async fn serves_js_asset_with_type() {
        // The app script is embedded and served with a JS content type.
        let (status, ctype, _) = fetch("/web/admin/app.js").await;
        assert_eq!(status, StatusCode::OK);
        assert!(ctype.starts_with("text/javascript"));
    }
}
