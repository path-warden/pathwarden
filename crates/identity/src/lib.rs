//! Identity types and certificate-encoded identity extraction (design.md §3.3; Requirements 3, 4, 6).
//!
//! This crate owns the mapping between a pathwarden [`Identity`] and its X.509 encoding, so both the
//! issuing side (`pw-ca`) and the verifying side (services) share one definition. Identity is always
//! read from a certificate the cluster CA verified — [`identity_from_trusted_header`] decodes the
//! certificate the proxy vouched for after CA-verifying it at the TLS layer, never a request body or
//! a client-supplied bearer token, so a caller cannot assert a username or roles it does not hold
//! (Requirement 1.1-1.5, 4.4).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use base64::Engine;
use http::HeaderMap;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

/// Custom X.509 extension OIDs. These encode pathwarden identity facts that have no standard slot.
pub const OID_TRAITS: &str = "1.3.9999.1.1";
pub const OID_PINNED_IP: &str = "1.3.9999.1.2";
pub const OID_BOT_NAME: &str = "1.3.9999.1.3";
pub const OID_RENEWABLE: &str = "1.3.9999.1.4";
pub const OID_ROUTE_TO_APP: &str = "1.3.9999.1.5";
/// Authoritative role list (JSON array). Roles live here rather than in repeated `Subject.O`
/// attributes because not every X.509 builder preserves duplicate RDNs of the same type; `O` is
/// still populated best-effort for human readability and used as a fallback when this is absent.
pub const OID_ROLES: &str = "1.3.9999.1.6";
/// Target leaf cluster for a cross-cluster (trusted-clusters) request (UTF-8 cluster name). Set by
/// the root when a user routes to a leaf; the root proxy bridges the connection over that leaf's
/// reverse tunnel (specs/trusted-clusters; Requirement 5.1).
pub const OID_ROUTE_TO_CLUSTER: &str = "1.3.9999.1.7";

/// Header the proxy sets to the base64(DER) of the TLS-verified client certificate. The auth service
/// treats this header as authoritative ONLY because the proxy CA-verifies the client certificate at
/// the TLS layer and strips any client-supplied copy before injecting the verified value
/// (Requirement 1.1-1.4). Identity must never be read from a client-controllable field.
pub const HEADER_VERIFIED_CERT: &str = "x-pathward-verified-cert";
/// Header the proxy sets to the real client source IP (Requirement 2.1-2.2). The proxy strips any
/// inbound copy; the auth service reads only this proxy-set value for rate limiting, IP pinning, and
/// audit.
pub const HEADER_CLIENT_IP: &str = "x-pathward-client-ip";

/// Standard subject attribute OIDs we read.
const OID_CN: &str = "2.5.4.3";
const OID_ORG: &str = "2.5.4.10";
const OID_STREET: &str = "2.5.4.9";

/// Identity traits: each key maps to one or more string values, sourced from IdP claims or local
/// user attributes and used in RBAC template interpolation.
pub type Traits = BTreeMap<String, Vec<String>>;

/// An authenticated principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Identity {
    pub username: String,
    pub roles: Vec<String>,
    #[serde(default)]
    pub traits: Traits,
}

/// Routing facts encoded in an app-scoped certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteToApp {
    pub name: String,
    pub session_id: String,
    pub target_port: u16,
    pub cluster: String,
}

/// The full identity decoded from a client certificate, including cert-level metadata used by the
/// issuance and impersonation guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertIdentity {
    pub identity: Identity,
    pub cluster: String,
    pub renewable: bool,
    pub bot_name: Option<String>,
    pub pinned_ip: Option<IpAddr>,
    pub route_to_app: Option<RouteToApp>,
    /// Target leaf cluster for a cross-cluster request (Requirement 5.1); `None` for local requests.
    pub route_to_cluster: Option<String>,
    pub not_after: SystemTime,
}

impl CertIdentity {
    /// Whether the certificate is expired relative to `now`.
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.not_after
    }
}

/// Clamp a requested credential TTL: a zero request means "use the default"; a non-zero `max` caps
/// the result. The cap is applied silently — callers may always request more (Requirement 6.2-3).
pub fn cap_ttl(requested: Duration, max: Duration, default: Duration) -> Duration {
    let ttl = if requested.is_zero() { default } else { requested };
    if max.is_zero() {
        ttl
    } else {
        ttl.min(max)
    }
}

/// Decode the caller's identity from the proxy-injected trusted certificate header
/// ([`HEADER_VERIFIED_CERT`] = `base64(DER)`).
///
/// SECURITY: this header is authoritative ONLY because the proxy CA-verifies the client certificate
/// at the TLS layer (proof of possession comes from the TLS handshake) and strips any client-supplied
/// copy of this header before injecting the verified value. The auth service must be reachable only
/// through that proxy. A client-supplied `Authorization: Bearer` token is deliberately NOT an identity
/// source (Requirement 1.1-1.5).
///
/// Returns [`Error::Unauthenticated`] when the header is absent (401) and [`Error::BadParameter`] when
/// the base64/DER cannot be decoded.
pub fn identity_from_trusted_header(headers: &HeaderMap) -> Result<CertIdentity> {
    let value = headers
        .get(HEADER_VERIFIED_CERT)
        .ok_or_else(|| Error::unauthenticated("missing verified-certificate header"))?;
    let text = value
        .to_str()
        .map_err(|_| Error::unauthenticated("verified-certificate header is not valid text"))?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| Error::bad_parameter(format!("certificate base64: {e}")))?;
    parse_cert_der(&der)
}

/// Decode a [`CertIdentity`] from DER certificate bytes.
pub fn parse_cert_der(der: &[u8]) -> Result<CertIdentity> {
    use x509_parser::prelude::*;

    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| Error::bad_parameter(format!("certificate parse: {e}")))?;

    let mut username = String::new();
    let mut org_roles = Vec::new();
    let mut cluster = String::new();
    for rdn in cert.subject().iter() {
        for attr in rdn.iter() {
            let oid = attr.attr_type().to_id_string();
            let val = attr.as_str().unwrap_or_default().to_string();
            match oid.as_str() {
                OID_CN => username = val,
                OID_ORG => org_roles.push(val),
                OID_STREET => cluster = val,
                _ => {}
            }
        }
    }

    let mut roles = org_roles;
    let mut traits = Traits::new();
    let mut renewable = false;
    let mut bot_name = None;
    let mut pinned_ip = None;
    let mut route_to_app = None;
    let mut route_to_cluster = None;
    for ext in cert.extensions() {
        match ext.oid.to_id_string().as_str() {
            OID_TRAITS => {
                traits = serde_json::from_slice(ext.value).unwrap_or_default();
            }
            OID_ROLES => {
                // Authoritative role list overrides any best-effort `O` attributes.
                if let Ok(parsed) = serde_json::from_slice::<Vec<String>>(ext.value) {
                    roles = parsed;
                }
            }
            OID_RENEWABLE => renewable = true,
            OID_BOT_NAME => {
                bot_name = std::str::from_utf8(ext.value).ok().map(str::to_string);
            }
            OID_PINNED_IP => {
                pinned_ip = std::str::from_utf8(ext.value)
                    .ok()
                    .and_then(|s| s.parse::<IpAddr>().ok());
            }
            OID_ROUTE_TO_APP => {
                route_to_app = serde_json::from_slice(ext.value).ok();
            }
            OID_ROUTE_TO_CLUSTER => {
                route_to_cluster = std::str::from_utf8(ext.value).ok().map(str::to_string);
            }
            _ => {}
        }
    }

    let not_after = system_time_from_timestamp(cert.validity().not_after.timestamp());

    Ok(CertIdentity {
        identity: Identity {
            username,
            roles,
            traits,
        },
        cluster,
        renewable,
        bot_name,
        pinned_ip,
        route_to_app,
        route_to_cluster,
        not_after,
    })
}

fn system_time_from_timestamp(secs: i64) -> SystemTime {
    if secs >= 0 {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        SystemTime::UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use http::header::AUTHORIZATION;

    const SECS: u64 = 1;
    const HOUR: u64 = 3600;

    #[test]
    fn cap_ttl_zero_request_uses_default() {
        let got = cap_ttl(
            Duration::ZERO,
            Duration::from_secs(HOUR),
            Duration::from_secs(10 * SECS),
        );
        assert_eq!(got, Duration::from_secs(10));
    }

    #[test]
    fn cap_ttl_caps_excess_request() {
        let got = cap_ttl(
            Duration::from_secs(100 * HOUR),
            Duration::from_secs(HOUR),
            Duration::from_secs(10),
        );
        assert_eq!(got, Duration::from_secs(HOUR), "must clamp to max");
    }

    #[test]
    fn cap_ttl_passes_request_below_max() {
        let got = cap_ttl(
            Duration::from_secs(30 * 60),
            Duration::from_secs(HOUR),
            Duration::from_secs(10),
        );
        assert_eq!(got, Duration::from_secs(30 * 60));
    }

    #[test]
    fn cap_ttl_zero_max_means_uncapped() {
        let got = cap_ttl(
            Duration::from_secs(100 * HOUR),
            Duration::ZERO,
            Duration::from_secs(10),
        );
        assert_eq!(got, Duration::from_secs(100 * HOUR));
    }

    #[test]
    fn cap_ttl_boundary_equal_to_max_is_kept() {
        let max = Duration::from_secs(HOUR);
        assert_eq!(cap_ttl(max, max, Duration::from_secs(1)), max);
    }

    fn self_signed_der() -> Vec<u8> {
        let ck = rcgen::generate_simple_self_signed(vec!["node.example".to_string()]).unwrap();
        ck.cert.der().as_ref().to_vec()
    }

    fn trusted_header(der: &[u8]) -> HeaderMap {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_VERIFIED_CERT, b64.parse().unwrap());
        headers
    }

    #[test]
    fn trusted_header_missing_is_unauthenticated() {
        let headers = HeaderMap::new();
        assert!(matches!(
            identity_from_trusted_header(&headers),
            Err(Error::Unauthenticated(_))
        ));
    }

    #[test]
    fn trusted_header_bad_base64_is_bad_parameter() {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_VERIFIED_CERT, "!!!not-base64!!!".parse().unwrap());
        assert!(matches!(
            identity_from_trusted_header(&headers),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn trusted_header_decodes_same_as_parse_cert_der() {
        let der = self_signed_der();
        let from_header = identity_from_trusted_header(&trusted_header(&der)).unwrap();
        let direct = parse_cert_der(&der).unwrap();
        assert_eq!(
            from_header, direct,
            "trusted-header decode must match the pure DER decoder"
        );
    }

    #[test]
    fn the_authorization_bearer_header_is_not_an_identity_source() {
        // A caller-supplied Authorization: Bearer header must NOT yield an identity: the only
        // accepted source is the proxy-injected verified-cert header (Requirement 1.1-1.4).
        let der = self_signed_der();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {b64}").parse().unwrap());
        assert!(matches!(
            identity_from_trusted_header(&headers),
            Err(Error::Unauthenticated(_))
        ));
    }

    #[test]
    fn timestamp_conversion_roundtrips() {
        let t = system_time_from_timestamp(1_700_000_000);
        let secs = t
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(secs, 1_700_000_000);
    }
}
