//! Application relay: upstream routing and connection limiting (design.md §3.10; Requirement 13).
//!
//! This crate implements the app relay's distinctive, parity-critical logic:
//! - [`pick_dial_target`] resolves which upstream address to dial, including multi-port TCP apps
//!   (`tcp_ports` ranges). An out-of-range `target_port` is a [`Error::BadParameter`] — a routing
//!   error, not an authorization error (Requirement 13.2).
//! - [`ConnLimiter`] enforces pre-auth per-IP and post-auth per-username connection caps
//!   (Requirement 13.5).
//!
//! The guarded Hyper reverse proxy replaces reserved headers with fresh authenticated app
//! assertions; TCP apps retain an owned bidirectional pipe over authenticated relay channels.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod http_proxy;
pub mod relay;

use parking_lot::Mutex;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A TCP port (or inclusive range) exposed by a multi-port app. `end_port == 0` means a single port.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TcpPort {
    pub port: u16,
    #[serde(default)]
    pub end_port: u16,
}

impl TcpPort {
    fn contains(&self, port: u16) -> bool {
        let end = if self.end_port == 0 {
            self.port
        } else {
            self.end_port
        };
        port >= self.port && port <= end
    }
}

/// An enrolled application's routing spec.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppSpec {
    /// Upstream URI, e.g. `tcp://db.internal:5432`, `http://localhost:8080`, or (multi-port)
    /// `tcp://db.internal` with `tcp_ports` populated.
    pub uri: String,
    #[serde(default)]
    pub tcp_ports: Vec<TcpPort>,
    /// Explicit trust roots for HTTPS upstreams, independent of cluster tunnel trust.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_ca_pems: Vec<String>,
}

/// Resolve the upstream address to dial for `target_port` (the port from the verified app cert's
/// `RouteToApp`). For single-port apps `target_port == 0` means "use the URI as-is".
pub fn pick_dial_target(app: &AppSpec, target_port: u16) -> Result<String> {
    let (scheme, host, uri_port) = parse_uri(&app.uri)?;
    if validate_port(uri_port, target_port, app.tcp_ports.iter().cloned())? {
        Ok(format!("{scheme}{host}:{target_port}"))
    } else {
        Ok(app.uri.clone())
    }
}

/// Check a certificate's port against enrollment without allocating a routing spec or dial URI.
pub fn validate_target_port(
    uri: &str,
    target_port: u16,
    ports: impl IntoIterator<Item = TcpPort>,
) -> Result<()> {
    let (_, _, uri_port) = parse_uri(uri)?;
    validate_port(uri_port, target_port, ports).map(|_| ())
}

/// Returns whether the enrollment is multi-port and therefore needs a rewritten dial URI.
fn validate_port(
    uri_port: Option<u16>,
    target_port: u16,
    ports: impl IntoIterator<Item = TcpPort>,
) -> Result<bool> {
    let mut ports = ports.into_iter().peekable();
    if ports.peek().is_none() {
        if target_port == 0 || uri_port == Some(target_port) {
            Ok(false)
        } else {
            Err(Error::bad_parameter(format!(
                "target_port {target_port} does not match single-port app"
            )))
        }
    } else if ports.any(|port| port.contains(target_port)) {
        Ok(true)
    } else {
        Err(Error::bad_parameter(format!(
            "target_port {target_port} not in tcp_ports"
        )))
    }
}

/// Parse a `scheme://host[:port]` URI into `(scheme_prefix, host, port)`. `scheme_prefix` keeps the
/// trailing `://` so callers can rebuild the URI.
fn parse_uri(uri: &str) -> Result<(&str, &str, Option<u16>)> {
    let (scheme, rest) = match uri.find("://") {
        Some(index) => uri.split_at(index + 3),
        None => ("", uri),
    };
    // Strip any path component.
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| Error::bad_parameter(format!("invalid port in uri: {uri}")))?;
            Ok((scheme, host, Some(port)))
        }
        None => Ok((scheme, authority, None)),
    }
}

/// Per-key concurrent-connection limiter. `max == 0` disables limiting.
pub struct ConnLimiter {
    max: usize,
    counts: Mutex<HashMap<String, usize>>,
}

impl ConnLimiter {
    pub fn new(max: usize) -> Self {
        ConnLimiter {
            max,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Try to acquire a slot for `key`. Returns `true` if acquired (the caller must later
    /// [`release`](Self::release)), `false` if `key` is at its limit.
    pub fn acquire(&self, key: &str) -> bool {
        if self.max == 0 {
            return true;
        }
        let mut counts = self.counts.lock();
        let entry = counts.entry(key.to_string()).or_insert(0);
        if *entry >= self.max {
            false
        } else {
            *entry += 1;
            true
        }
    }

    /// Release a previously acquired slot for `key`.
    pub fn release(&self, key: &str) {
        if self.max == 0 {
            return;
        }
        let mut counts = self.counts.lock();
        if let Some(entry) = counts.get_mut(key) {
            *entry = entry.saturating_sub(1);
            if *entry == 0 {
                counts.remove(key);
            }
        }
    }

    /// Current in-use count for `key` (for tests/metrics).
    pub fn in_use(&self, key: &str) -> usize {
        self.counts.lock().get(key).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn single(uri: &str) -> AppSpec {
        AppSpec {
            uri: uri.to_string(),
            tcp_ports: Vec::new(),
            tls_ca_pems: Vec::new(),
        }
    }

    #[test]
    fn single_port_zero_target_uses_uri() -> TestResult {
        let app = single("tcp://db.internal:5432");
        assert_eq!(pick_dial_target(&app, 0)?, "tcp://db.internal:5432");
        Ok(())
    }

    #[test]
    fn single_port_matching_target_ok() -> TestResult {
        let app = single("tcp://db.internal:5432");
        assert_eq!(pick_dial_target(&app, 5432)?, "tcp://db.internal:5432");
        Ok(())
    }

    #[test]
    fn single_port_mismatched_target_is_bad_parameter() {
        let app = single("tcp://db.internal:5432");
        assert!(matches!(
            pick_dial_target(&app, 9999),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn multi_port_target_in_range_rewrites_port() -> TestResult {
        let app = AppSpec {
            uri: "tcp://db.internal".to_string(),
            tls_ca_pems: Vec::new(),
            tcp_ports: vec![TcpPort {
                port: 5432,
                end_port: 5439,
            }],
        };
        assert_eq!(pick_dial_target(&app, 5435)?, "tcp://db.internal:5435");
        // Boundaries are inclusive.
        assert_eq!(pick_dial_target(&app, 5432)?, "tcp://db.internal:5432");
        assert_eq!(pick_dial_target(&app, 5439)?, "tcp://db.internal:5439");
        Ok(())
    }

    #[test]
    fn multi_port_out_of_range_is_bad_parameter() {
        let app = AppSpec {
            uri: "tcp://db.internal".to_string(),
            tls_ca_pems: Vec::new(),
            tcp_ports: vec![TcpPort {
                port: 5432,
                end_port: 5439,
            }],
        };
        assert!(matches!(
            pick_dial_target(&app, 6000),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn multi_port_single_entry_range() -> TestResult {
        let app = AppSpec {
            uri: "tcp://svc".to_string(),
            tls_ca_pems: Vec::new(),
            tcp_ports: vec![TcpPort {
                port: 8080,
                end_port: 0,
            }],
        };
        assert_eq!(pick_dial_target(&app, 8080)?, "tcp://svc:8080");
        assert!(pick_dial_target(&app, 8081).is_err());
        Ok(())
    }

    #[test]
    fn http_uri_parses() -> TestResult {
        let app = single("http://localhost:8080");
        assert_eq!(pick_dial_target(&app, 0)?, "http://localhost:8080");
        Ok(())
    }

    #[test]
    fn conn_limiter_caps_per_key() {
        let l = ConnLimiter::new(2);
        assert!(l.acquire("1.2.3.4"));
        assert!(l.acquire("1.2.3.4"));
        assert!(!l.acquire("1.2.3.4"), "third over the cap");
        // A different key is independent.
        assert!(l.acquire("5.6.7.8"));
        l.release("1.2.3.4");
        assert!(l.acquire("1.2.3.4"), "slot freed");
    }

    #[test]
    fn conn_limiter_zero_is_unlimited() {
        let l = ConnLimiter::new(0);
        for _ in 0..1000 {
            assert!(l.acquire("x"));
        }
        assert_eq!(l.in_use("x"), 0);
    }

    #[test]
    fn conn_limiter_release_cleans_up() {
        let l = ConnLimiter::new(5);
        l.acquire("k");
        assert_eq!(l.in_use("k"), 1);
        l.release("k");
        assert_eq!(l.in_use("k"), 0);
        // Releasing below zero is safe.
        l.release("k");
        assert_eq!(l.in_use("k"), 0);
    }
}
