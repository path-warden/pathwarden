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

/// Custom X.509 extension OIDs, on pathwarden's IANA Private-Enterprise arc `1.3.6.1.4.1.66208.1.x`.
/// These encode pathwarden identity facts that have no standard slot.
///
/// `66208` is pathwarden's registered IANA Private Enterprise Number. Every OID here derives from this
/// one arc so the encoder (`pw-ca`) and this decoder can never drift.
pub const OID_TRAITS: &str = "1.3.6.1.4.1.66208.1.1";
pub const OID_PINNED_IP: &str = "1.3.6.1.4.1.66208.1.2";
pub const OID_BOT_NAME: &str = "1.3.6.1.4.1.66208.1.3";
pub const OID_RENEWABLE: &str = "1.3.6.1.4.1.66208.1.4";
pub const OID_ROUTE_TO_APP: &str = "1.3.6.1.4.1.66208.1.5";
/// Authoritative role list (JSON array). Roles live here rather than in repeated `Subject.O`
/// attributes because not every X.509 builder preserves duplicate RDNs of the same type; `O` is
/// still populated best-effort for human readability and used as a fallback when this is absent.
pub const OID_ROLES: &str = "1.3.6.1.4.1.66208.1.6";
/// Target leaf cluster for a cross-cluster (trusted-clusters) request (UTF-8 cluster name). Set by
/// the root when a user routes to a leaf; the root proxy bridges the connection over that leaf's
/// reverse tunnel (specs/trusted-clusters; Requirement 5.1).
pub const OID_ROUTE_TO_CLUSTER: &str = "1.3.6.1.4.1.66208.1.7";
/// Durable bot-instance id, established at join, that a renewable bot cert is bound to
/// (teleport-parity-hardening Requirement 1.1-1.2). UTF-8.
pub const OID_BOT_INSTANCE: &str = "1.3.6.1.4.1.66208.1.8";
/// Monotonic generation counter for a renewable bot cert; compare-and-swapped on every renewal so a
/// cloned credential is detected (teleport-parity-hardening Requirement 1.1). ASCII decimal.
pub const OID_GENERATION: &str = "1.3.6.1.4.1.66208.1.9";
/// Per-session MFA marker (specs/per-session-mfa-and-ttl; REQ-138). Presence encodes that this
/// certificate was issued through a fresh, single-use WebAuthn step-up — mirroring `OID_RENEWABLE`,
/// the extension's presence is the truth and it carries no value. Because it is a CA-signed extension
/// inside the holder's own certificate, the marker is bound to that identity and cannot be lifted onto
/// another certificate (REQ-139). No predecessor arc (introduced after the `1.3.9999.x` migration).
pub const OID_MFA_VERIFIED: &str = "1.3.6.1.4.1.66208.1.10";
/// Database resource and session facts in a database-scoped client certificate.
pub const OID_ROUTE_TO_DATABASE: &str = "1.3.6.1.4.1.66208.1.11";

/// Predecessor arc (collides with Teleport's `1.3.9999.x` meanings). Accepted on **decode only**
/// during a grace window >= the maximum certificate TTL, so certificates issued before the migration
/// keep parsing until they naturally expire (Requirement 3.4). The encoder never emits these. Delete
/// this block once the window has elapsed — a single documented change (Requirement 3.5).
const OLD_OID_TRAITS: &str = "1.3.9999.1.1";
const OLD_OID_PINNED_IP: &str = "1.3.9999.1.2";
const OLD_OID_BOT_NAME: &str = "1.3.9999.1.3";
const OLD_OID_RENEWABLE: &str = "1.3.9999.1.4";
const OLD_OID_ROUTE_TO_APP: &str = "1.3.9999.1.5";
const OLD_OID_ROLES: &str = "1.3.9999.1.6";
const OLD_OID_ROUTE_TO_CLUSTER: &str = "1.3.9999.1.7";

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
    /// True iff the certificate carried a fresh per-session MFA step-up marker (`OID_MFA_VERIFIED`).
    /// A policy input consumed by the RBAC checker when a role requires per-session MFA (REQ-142).
    /// `#[serde(default)]` keeps identities serialized before this feature readable (defaults false).
    #[serde(default)]
    pub mfa_verified: bool,
}

/// Routing facts encoded in an app-scoped certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteToApp {
    pub name: String,
    pub session_id: String,
    pub target_port: u16,
    pub cluster: String,
}

/// Routing facts encoded in a database-scoped certificate.
///
/// The database user is deliberately absent: the relay resolves it from the verified identity and
/// the reviewed resource mapping rather than trusting a client-controlled certificate claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteToDatabase {
    pub resource: String,
    pub protocol: String,
    pub session_id: String,
}

impl RouteToDatabase {
    /// Verify that a peer's signed database route is bound to the expected resource, protocol, and
    /// session. The relay calls this before opening any upstream connection.
    pub fn matches(&self, resource: &str, protocol: &str, session_id: &str) -> bool {
        self.resource == resource && self.protocol == protocol && self.session_id == session_id
    }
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
    pub route_to_database: Option<RouteToDatabase>,
    /// Target leaf cluster for a cross-cluster request (Requirement 5.1); `None` for local requests.
    pub route_to_cluster: Option<String>,
    /// Bot-instance id (`OID_BOT_INSTANCE`) and monotonic generation (`OID_GENERATION`) carried by a
    /// renewable bot cert; both `None` for non-renewable certs (teleport-parity-hardening Req 1.1, 1.7).
    pub bot_instance: Option<String>,
    pub generation: Option<u64>,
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
    let ttl = if requested.is_zero() {
        default
    } else {
        requested
    };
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
            let val = attr
                .as_str()
                .map_err(|error| Error::bad_parameter(format!("certificate subject: {error}")))?
                .to_string();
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
    let mut route_to_database = None;
    let mut route_to_cluster = None;
    let mut bot_instance = None;
    let mut generation = None;
    let mut mfa_verified = false;
    for ext in cert.extensions() {
        // Dual-read: accept the current arc and its predecessor during the grace window (Req 3.4).
        match ext.oid.to_id_string().as_str() {
            OID_TRAITS | OLD_OID_TRAITS => {
                traits = serde_json::from_slice(ext.value).map_err(|error| {
                    Error::bad_parameter(format!("invalid traits extension: {error}"))
                })?;
            }
            OID_ROLES | OLD_OID_ROLES => {
                roles = serde_json::from_slice(ext.value).map_err(|error| {
                    Error::bad_parameter(format!("invalid roles extension: {error}"))
                })?;
            }
            OID_RENEWABLE | OLD_OID_RENEWABLE => renewable = true,
            OID_BOT_NAME | OLD_OID_BOT_NAME => {
                bot_name = Some(
                    std::str::from_utf8(ext.value)
                        .map_err(|error| {
                            Error::bad_parameter(format!("invalid bot name extension: {error}"))
                        })?
                        .to_string(),
                );
            }
            OID_PINNED_IP | OLD_OID_PINNED_IP => {
                let value = std::str::from_utf8(ext.value).map_err(|error| {
                    Error::bad_parameter(format!("invalid pinned IP extension: {error}"))
                })?;
                pinned_ip = Some(value.parse::<IpAddr>().map_err(|error| {
                    Error::bad_parameter(format!("invalid pinned IP extension: {error}"))
                })?);
            }
            OID_ROUTE_TO_APP | OLD_OID_ROUTE_TO_APP => {
                route_to_app = Some(serde_json::from_slice(ext.value).map_err(|error| {
                    Error::bad_parameter(format!("invalid application route extension: {error}"))
                })?);
            }
            OID_ROUTE_TO_DATABASE => {
                route_to_database = Some(
                    serde_json::from_slice(ext.value)
                        .map_err(|_| Error::bad_parameter("invalid database route extension"))?,
                );
            }
            OID_ROUTE_TO_CLUSTER | OLD_OID_ROUTE_TO_CLUSTER => {
                route_to_cluster = Some(
                    std::str::from_utf8(ext.value)
                        .map_err(|error| {
                            Error::bad_parameter(format!(
                                "invalid cluster route extension: {error}"
                            ))
                        })?
                        .to_string(),
                );
            }
            // New (no predecessor arc): bot-instance id and generation counter (Req 1.1).
            OID_BOT_INSTANCE => {
                bot_instance = Some(
                    std::str::from_utf8(ext.value)
                        .map_err(|error| {
                            Error::bad_parameter(format!("invalid bot instance extension: {error}"))
                        })?
                        .to_string(),
                );
            }
            OID_GENERATION => {
                let value = std::str::from_utf8(ext.value).map_err(|error| {
                    Error::bad_parameter(format!("invalid generation extension: {error}"))
                })?;
                generation = Some(value.parse::<u64>().map_err(|error| {
                    Error::bad_parameter(format!("invalid generation extension: {error}"))
                })?);
            }
            OID_MFA_VERIFIED => mfa_verified = true,
            _ => {}
        }
    }

    let not_after = system_time_from_timestamp(cert.validity().not_after.timestamp());

    Ok(CertIdentity {
        identity: Identity {
            username,
            roles,
            traits,
            mfa_verified,
        },
        cluster,
        renewable,
        bot_name,
        pinned_ip,
        route_to_app,
        route_to_database,
        route_to_cluster,
        bot_instance,
        generation,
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
mod tests {
    use super::*;
    use http::header::AUTHORIZATION;
    use pw_test_support::TestResult;

    const SECS: u64 = 1;
    const HOUR: u64 = 3600;

    #[test]
    fn cap_ttl_zero_request_uses_default() -> TestResult {
        let got = cap_ttl(
            Duration::ZERO,
            Duration::from_secs(HOUR),
            Duration::from_secs(10 * SECS),
        );
        assert_eq!(got, Duration::from_secs(10));
        Ok(())
    }

    #[test]
    fn cap_ttl_caps_excess_request() -> TestResult {
        let got = cap_ttl(
            Duration::from_secs(100 * HOUR),
            Duration::from_secs(HOUR),
            Duration::from_secs(10),
        );
        assert_eq!(got, Duration::from_secs(HOUR), "must clamp to max");
        Ok(())
    }

    #[test]
    fn cap_ttl_passes_request_below_max() -> TestResult {
        let got = cap_ttl(
            Duration::from_secs(30 * 60),
            Duration::from_secs(HOUR),
            Duration::from_secs(10),
        );
        assert_eq!(got, Duration::from_secs(30 * 60));
        Ok(())
    }

    #[test]
    fn cap_ttl_zero_max_means_uncapped() -> TestResult {
        let got = cap_ttl(
            Duration::from_secs(100 * HOUR),
            Duration::ZERO,
            Duration::from_secs(10),
        );
        assert_eq!(got, Duration::from_secs(100 * HOUR));
        Ok(())
    }

    #[test]
    fn cap_ttl_boundary_equal_to_max_is_kept() -> TestResult {
        let max = Duration::from_secs(HOUR);
        assert_eq!(cap_ttl(max, max, Duration::from_secs(1)), max);
        Ok(())
    }

    fn self_signed_der() -> TestResult<Vec<u8>> {
        let ck = rcgen::generate_simple_self_signed(vec!["node.example".to_string()])?;
        Ok(ck.cert.der().as_ref().to_vec())
    }

    fn trusted_header(der: &[u8]) -> TestResult<HeaderMap> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_VERIFIED_CERT, b64.parse()?);
        Ok(headers)
    }

    #[test]
    fn trusted_header_missing_is_unauthenticated() -> TestResult {
        let headers = HeaderMap::new();
        assert!(matches!(
            identity_from_trusted_header(&headers),
            Err(Error::Unauthenticated(_))
        ));
        Ok(())
    }

    #[test]
    fn trusted_header_bad_base64_is_bad_parameter() -> TestResult {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_VERIFIED_CERT, "!!!not-base64!!!".parse()?);
        assert!(matches!(
            identity_from_trusted_header(&headers),
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[test]
    fn trusted_header_decodes_same_as_parse_cert_der() -> TestResult {
        let der = self_signed_der()?;
        let from_header = identity_from_trusted_header(&trusted_header(&der)?)?;
        let direct = parse_cert_der(&der)?;
        assert_eq!(
            from_header, direct,
            "trusted-header decode must match the pure DER decoder"
        );
        Ok(())
    }

    #[test]
    fn the_authorization_bearer_header_is_not_an_identity_source() -> TestResult {
        // A caller-supplied Authorization: Bearer header must NOT yield an identity: the only
        // accepted source is the proxy-injected verified-cert header (Requirement 1.1-1.4).
        let der = self_signed_der()?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {b64}").parse()?);
        assert!(matches!(
            identity_from_trusted_header(&headers),
            Err(Error::Unauthenticated(_))
        ));
        Ok(())
    }

    #[test]
    fn timestamp_conversion_roundtrips() -> TestResult {
        let t = system_time_from_timestamp(1_700_000_000);
        let secs = t.duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
        assert_eq!(secs, 1_700_000_000);
        Ok(())
    }

    fn oid_vec(s: &str) -> TestResult<Vec<u64>> {
        Ok(s.split('.')
            .map(str::parse)
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Build a self-signed cert (CN=bot-1, cluster=clusterA) carrying the given custom extensions.
    fn cert_with_exts(exts: &[(&str, Vec<u8>)]) -> TestResult<Vec<u8>> {
        use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "bot-1");
        dn.push(DnType::CustomDnType(vec![2, 5, 4, 9]), "clusterA");
        params.distinguished_name = dn;
        for (oid, content) in exts {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(oid)?,
                    content.clone(),
                ));
        }
        Ok(params.self_signed(&key)?.der().as_ref().to_vec())
    }

    #[test]
    fn new_arc_roundtrips_all_extensions() -> TestResult {
        let mut traits = Traits::new();
        traits.insert("team".into(), vec!["eng".into()]);
        let route = RouteToApp {
            name: "web".into(),
            session_id: "s1".into(),
            target_port: 8080,
            cluster: "clusterA".into(),
        };
        let database_route = RouteToDatabase {
            resource: "payments".into(),
            protocol: "postgresql".into(),
            session_id: "db-s1".into(),
        };
        let der = cert_with_exts(&[
            (OID_ROLES, serde_json::to_vec(&vec!["admin".to_string()])?),
            (OID_TRAITS, serde_json::to_vec(&traits)?),
            (OID_RENEWABLE, vec![1u8]),
            (OID_BOT_NAME, b"mybot".to_vec()),
            (OID_PINNED_IP, b"10.0.0.1".to_vec()),
            (OID_ROUTE_TO_APP, serde_json::to_vec(&route)?),
            (OID_ROUTE_TO_DATABASE, serde_json::to_vec(&database_route)?),
            (OID_ROUTE_TO_CLUSTER, b"leaf-east".to_vec()),
        ])?;
        assert!(database_route.matches("payments", "postgresql", "db-s1"));
        assert!(!database_route.matches("payments", "mysql", "db-s1"));
        assert!(!database_route.matches("other", "postgresql", "db-s1"));
        assert!(!database_route.matches("payments", "postgresql", "other"));
        let id = parse_cert_der(&der)?;
        assert_eq!(id.identity.roles, vec!["admin".to_string()]);
        assert_eq!(id.identity.traits, traits);
        assert!(id.renewable);
        assert_eq!(id.bot_name.as_deref(), Some("mybot"));
        assert_eq!(id.pinned_ip, Some("10.0.0.1".parse()?));
        assert_eq!(id.route_to_app, Some(route));
        assert_eq!(id.route_to_database, Some(database_route));
        assert_eq!(id.route_to_cluster.as_deref(), Some("leaf-east"));
        assert_eq!(id.cluster, "clusterA");
        assert_eq!(id.identity.username, "bot-1");
        assert!(!id.is_expired(SystemTime::now()));
        assert!(id.is_expired(id.not_after));
        Ok(())
    }

    #[test]
    fn database_route_extension_rejects_unknown_fields() -> TestResult {
        let der = cert_with_exts(&[(
            OID_ROUTE_TO_DATABASE,
            br#"{"resource":"payments","protocol":"postgresql","session_id":"s1","username":"reader"}"#
                .to_vec(),
        )])?;
        assert!(parse_cert_der(&der).is_err());
        Ok(())
    }

    #[test]
    fn malformed_database_route_extension_is_rejected() -> TestResult {
        let der = cert_with_exts(&[(OID_ROUTE_TO_DATABASE, b"not-json".to_vec())])?;
        assert!(parse_cert_der(&der).is_err());
        Ok(())
    }

    #[test]
    fn old_arc_still_decodes_during_grace() -> TestResult {
        // A certificate issued under the predecessor arc must still parse (Req 3.4).
        let der = cert_with_exts(&[
            (OLD_OID_ROLES, serde_json::to_vec(&vec!["ops".to_string()])?),
            (OLD_OID_RENEWABLE, vec![1u8]),
            (OLD_OID_BOT_NAME, b"legacybot".to_vec()),
        ])?;
        let id = parse_cert_der(&der)?;
        assert_eq!(id.identity.roles, vec!["ops".to_string()]);
        assert!(id.renewable);
        assert_eq!(id.bot_name.as_deref(), Some("legacybot"));
        Ok(())
    }

    #[test]
    fn mfa_verified_extension_decodes_to_true_and_absence_to_false() -> TestResult {
        // Presence of OID_MFA_VERIFIED marks the identity MFA-verified (REQ-137/138).
        let with = cert_with_exts(&[
            (OID_ROLES, serde_json::to_vec(&vec!["admin".to_string()])?),
            (OID_MFA_VERIFIED, vec![1u8]),
        ])?;
        assert!(parse_cert_der(&with)?.identity.mfa_verified);

        // A cert without the extension (as every pre-feature cert) decodes to not-verified (REQ-150).
        let without =
            cert_with_exts(&[(OID_ROLES, serde_json::to_vec(&vec!["admin".to_string()])?)])?;
        assert!(!parse_cert_der(&without)?.identity.mfa_verified);
        Ok(())
    }

    #[test]
    fn extension_oids_are_on_the_pen_arc_not_teleports() -> TestResult {
        // Guards against regressing to the colliding arc (Req 3.1).
        for oid in [
            OID_TRAITS,
            OID_PINNED_IP,
            OID_BOT_NAME,
            OID_RENEWABLE,
            OID_ROUTE_TO_APP,
            OID_ROLES,
            OID_ROUTE_TO_CLUSTER,
            OID_MFA_VERIFIED,
        ] {
            assert!(
                oid.starts_with("1.3.6.1.4.1.66208.1."),
                "{oid} not on PEN arc"
            );
            assert!(
                !oid.starts_with("1.3.9999."),
                "{oid} still on the colliding arc"
            );
        }
        Ok(())
    }
}
