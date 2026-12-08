//! ALPN protocol identifiers and routing (design.md §2.3, §3; Requirement 1.4).
//!
//! The proxy listens on a single port and routes each TLS connection by its negotiated ALPN to the
//! appropriate handler. Tunnel ALPNs additionally require mutual TLS (enforced in the ingress).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub const ALPN_AUTH: &[u8] = b"pathward-auth";
pub const ALPN_TUNNEL: &[u8] = b"pathward-tunnel";
pub const ALPN_TUNNEL_TLS: &[u8] = b"pathward-tunnel-tls";
pub const ALPN_PROXY_SSH: &[u8] = b"pathward-proxy-ssh";
/// Protected Pathway SSH outer transport; this ALPN always requires a client certificate.
pub const ALPN_PROXY_SSH_DEVICE: &[u8] = b"pathward-proxy-ssh-device";
/// Inner mutually-authenticated transport carried by the protected SSH outer stream.
pub const ALPN_SSH_DEVICE_V1: &[u8] = b"pathward-ssh-device-v1";
pub const ALPN_PROXY_KUBE: &[u8] = b"pathward-proxy-kube";
pub const ALPN_PROXY_APP: &[u8] = b"pathward-proxy-app";
/// Dedicated recovery transport. This ALPN is never accepted by normal user routes.
pub const ALPN_CA_RECOVERY: &[u8] = b"pathward-ca-recovery";
/// Database protocol proxy handler.
pub const ALPN_PROXY_DB: &[u8] = b"pathward-proxy-db";
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// TCP-proxy to the auth service.
    Auth,
    /// Reverse-tunnel ingress (mTLS required).
    Tunnel,
    /// Dedicated CA recovery control plane (mTLS required).
    CaRecovery,
    /// SSH proxy handler with a nested device-authenticated transport.
    ProxySshDevice,
    /// SSH proxy handler.
    ProxySsh,
    /// Kubernetes proxy handler.
    ProxyKube,
    /// Application proxy handler.
    ProxyApp,
    /// Database protocol proxy handler.
    ProxyDatabase,
    /// Browser web UI (h2 / http/1.1).
    Web,
}

/// Whether an ALPN value denotes a reverse tunnel (and thus requires mTLS).
pub fn is_tunnel(alpn: &[u8]) -> bool {
    alpn == ALPN_TUNNEL || alpn == ALPN_TUNNEL_TLS
}

/// Resolve the route for a negotiated ALPN, or `None` if unrecognized.
pub fn route_for(alpn: &[u8]) -> Option<Route> {
    match alpn {
        ALPN_AUTH => Some(Route::Auth),
        ALPN_TUNNEL | ALPN_TUNNEL_TLS => Some(Route::Tunnel),
        ALPN_CA_RECOVERY => Some(Route::CaRecovery),
        ALPN_PROXY_SSH_DEVICE => Some(Route::ProxySshDevice),
        ALPN_PROXY_SSH => Some(Route::ProxySsh),
        ALPN_PROXY_KUBE => Some(Route::ProxyKube),
        ALPN_PROXY_APP => Some(Route::ProxyApp),
        ALPN_PROXY_DB => Some(Route::ProxyDatabase),
        ALPN_H2 | ALPN_HTTP11 => Some(Route::Web),
        _ => None,
    }
}

/// ALPN values that require mutual TLS (tunnel, recovery, and protected SSH outer ingress).
pub fn mtls_alpns() -> Vec<Vec<u8>> {
    vec![
        ALPN_TUNNEL_TLS.to_vec(),
        ALPN_TUNNEL.to_vec(),
        ALPN_CA_RECOVERY.to_vec(),
        ALPN_PROXY_SSH_DEVICE.to_vec(),
    ]
}

/// ALPN values that require mutual TLS (tunnel ingress).
pub fn tunnel_alpns() -> Vec<Vec<u8>> {
    vec![ALPN_TUNNEL_TLS.to_vec(), ALPN_TUNNEL.to_vec()]
}

/// ALPN values served with optional (browser-compatible) client certificates.
///
/// `h2` is deliberately NOT advertised: the proxy's web bridge (`pw_proxy::web::serve_web`) speaks
/// HTTP/1.1 only, and rustls selects ALPN by server preference — advertising `h2` would make every
/// browser (which offers `h2, http/1.1`) negotiate HTTP/2 and then fail on the HTTP/1.1 response.
/// Offering only `http/1.1` makes browsers fall back to it. Re-add `ALPN_H2` here only once the
/// bridge actually serves HTTP/2.
pub fn open_alpns() -> Vec<Vec<u8>> {
    vec![
        ALPN_AUTH.to_vec(),
        ALPN_PROXY_SSH.to_vec(),
        ALPN_PROXY_KUBE.to_vec(),
        ALPN_PROXY_APP.to_vec(),
        ALPN_PROXY_DB.to_vec(),
        ALPN_HTTP11.to_vec(),
    ]
}

/// Does the offered ALPN list (from a ClientHello) include any tunnel ALPN?
pub fn offers_tunnel<'a, I: IntoIterator<Item = &'a [u8]>>(offered: I) -> bool {
    offered.into_iter().any(is_tunnel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_alpns_are_recognized() {
        assert!(is_tunnel(ALPN_TUNNEL));
        assert!(is_tunnel(ALPN_TUNNEL_TLS));
        assert!(!is_tunnel(ALPN_AUTH));
        assert!(!is_tunnel(ALPN_H2));
    }

    #[test]
    fn routes_map_correctly() {
        assert_eq!(route_for(ALPN_PROXY_SSH_DEVICE), Some(Route::ProxySshDevice));
        assert_eq!(route_for(ALPN_PROXY_SSH), Some(Route::ProxySsh));
        assert_eq!(route_for(ALPN_PROXY_APP), Some(Route::ProxyApp));
        assert_eq!(route_for(ALPN_PROXY_DB), Some(Route::ProxyDatabase));
        assert_eq!(route_for(ALPN_H2), Some(Route::Web));
        assert_eq!(route_for(ALPN_HTTP11), Some(Route::Web));
        assert_eq!(route_for(b"unknown"), None);
    }
    #[test]
    fn protected_ssh_alpns_are_distinct_and_not_open() {
        assert_eq!(route_for(ALPN_SSH_DEVICE_V1), None);
        let open = open_alpns();
        assert!(!open.contains(&ALPN_PROXY_SSH_DEVICE.to_vec()));
        assert!(!open.contains(&ALPN_SSH_DEVICE_V1.to_vec()));
        assert!(mtls_alpns().contains(&ALPN_PROXY_SSH_DEVICE.to_vec()));
    }

    #[test]
    fn open_alpns_advertise_http11_but_not_h2() {
        // The web bridge is HTTP/1.1-only; advertising h2 would make browsers negotiate HTTP/2 and
        // fail. Guard both directions so a regression is caught.
        let open = open_alpns();
        assert!(
            open.contains(&ALPN_HTTP11.to_vec()),
            "http/1.1 must be offered for browsers"
        );
        assert!(
            !open.contains(&ALPN_H2.to_vec()),
            "h2 must not be offered until the bridge speaks it"
        );
    }

    #[test]
    fn offers_tunnel_detects_tunnel_in_list() {
        let offered: Vec<&[u8]> = vec![ALPN_H2, ALPN_TUNNEL_TLS];
        assert!(offers_tunnel(offered));
        let browser: Vec<&[u8]> = vec![ALPN_H2, ALPN_HTTP11];
        assert!(!offers_tunnel(browser));
    }
}
