//! Identity types and certificate-encoded identity extraction.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use rustls::ServerConnection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod forwarded;
pub mod grants;
pub mod replica;
pub mod ssh;
mod transport_io;

/// Reserved legacy forwarding headers. They are never an identity source and are stripped at ingress.
pub const HEADER_VERIFIED_CERT: &str = "x-pathward-verified-cert";
pub const HEADER_CLIENT_IP: &str = "x-pathward-client-ip";
/// Cookie used to bind browser authentication flows to the browser that started them.
pub const BROWSER_BINDING_COOKIE: &str = "__Host-pathward_browser";

/// Negative transport marker only: possession never confers issue authority. Workload admission
/// must independently recover the accepted child grant by its verified certificate fingerprint.
pub const WORKLOAD_ISSUER_ROLE: &str = "pathwarden:workload-issuer";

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
/// Immutable account epochs for the subject and every delegating ancestor.
pub const OID_SUBJECT_AUTHORITY: &str = "1.3.6.1.4.1.66208.1.12";
/// Dedicated JSON extension for an enrolled host binding.
pub const OID_HOST_BINDING: &str = "1.3.6.1.4.1.66208.1.13";
/// Signed binding for an enrolled pathways host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBinding {
    pub host_id: String,
    pub backend: String,
    pub labels: BTreeMap<String, String>,
    pub profile_sha256: String,
    pub generation: u64,
    pub lease_id: String,
}

impl HostBinding {
    pub fn validate(&self, username: &str) -> Result<()> {
        if self.host_id.is_empty()
            || self.host_id.len() > 128
            || self.host_id != username
            || self.host_id.contains('/')
            || self.host_id.chars().any(char::is_control)
        {
            return Err(Error::bad_parameter(
                "host binding id must equal certificate username",
            ));
        }
        if self.backend.is_empty() || self.backend.len() > 128 {
            return Err(Error::bad_parameter("invalid host binding backend"));
        }
        if self.labels.len() > 32
            || self
                .labels
                .iter()
                .any(|(key, value)| key.is_empty() || key.len() > 64 || value.len() > 256)
        {
            return Err(Error::bad_parameter("invalid host binding labels"));
        }
        if self.profile_sha256.len() != 64
            || !self
                .profile_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(Error::bad_parameter("invalid host profile digest"));
        }
        if self.generation == 0 || self.lease_id.is_empty() || self.lease_id.len() > 256 {
            return Err(Error::bad_parameter(
                "invalid host binding generation or lease",
            ));
        }
        Ok(())
    }

    pub fn backend_key(&self) -> String {
        format!("{}:{}", self.backend, self.host_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLease {
    pub binding: HostBinding,
    pub expires_at: SystemTime,
}

impl HostLease {
    pub fn backend_key(&self) -> String {
        self.binding.backend_key()
    }
}
pub fn host_binding_key(host_id: &str) -> String {
    format!("/hosts/bindings/{host_id}")
}

pub fn host_lease_key(host_id: &str) -> String {
    format!("/hosts/leases/{host_id}")
}

/// Expiring presence predicate for one exact lease; renewal does not change its key.
pub fn host_lease_live_key(host_id: &str, lease_id: &str) -> String {
    format!("/hosts/live/{host_id}/{}", hex::encode(lease_id.as_bytes()))
}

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
    pub host_binding: Option<HostBinding>,
    pub route_to_app: Option<RouteToApp>,
    pub route_to_database: Option<RouteToDatabase>,
    /// Target leaf cluster for a cross-cluster request (Requirement 5.1); `None` for local requests.
    pub route_to_cluster: Option<String>,
    /// Bot-instance id (`OID_BOT_INSTANCE`) and monotonic generation (`OID_GENERATION`) carried by a
    /// renewable bot cert; both `None` for non-renewable certs (teleport-parity-hardening Req 1.1, 1.7).
    pub bot_instance: Option<String>,
    pub generation: Option<u64>,
    pub not_after: SystemTime,
    pub subject_authority: Vec<pw_backend::Condition>,
}

impl CertIdentity {
    /// Workload instances occupy a disjoint, server-generated namespace. Only a
    /// negative restriction: authorization also requires accepted CA and enrollment records.
    pub fn is_workload_parent(&self) -> bool {
        self.bot_instance
            .as_deref()
            .is_some_and(|id| id.starts_with("wi-"))
    }
    pub fn is_workload_issuer(&self) -> bool {
        self.identity
            .roles
            .iter()
            .any(|role| role == WORKLOAD_ISSUER_ROLE)
    }

    /// Whether the certificate is expired relative to `now`.
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.not_after
    }

    /// Missing epoch claims are readable for inspection, never usable as account authority.
    pub fn account_authority(&self) -> Result<&[pw_backend::Condition]> {
        let own_epoch = pw_locks::revocation::subject_key(&self.identity.username);
        let mut owns_epoch = false;
        for condition in &self.subject_authority {
            if pw_locks::revocation::subject_epoch_condition(condition).is_none() {
                return Err(Error::access_denied("invalid signed account authority"));
            }
            owns_epoch |= matches!(condition,
                pw_backend::Condition::Absent { key }

                    | pw_backend::Condition::Revision { key, .. } if key == &own_epoch);
        }
        if !owns_epoch {
            return Err(Error::access_denied("certificate lacks its account epoch"));
        }
        Ok(&self.subject_authority)
    }
    pub fn validate_host_identity(&self) -> Result<&HostBinding> {
        if self.identity.roles.as_slice() != ["pathways-host"] {
            return Err(Error::access_denied("certificate is not a pathways host"));
        }
        let binding = self
            .host_binding
            .as_ref()
            .ok_or_else(|| Error::access_denied("host binding is missing"))?;
        binding.validate(&self.identity.username)?;
        if !self.renewable
            || self.generation != Some(binding.generation)
            || self.bot_name.is_some()
            || self.bot_instance.is_some()
            || self.route_to_app.is_some()
            || self.route_to_database.is_some()
            || self.route_to_cluster.is_some()
        {
            return Err(Error::access_denied(
                "host certificate carries inconsistent authority",
            ));
        }
        Ok(binding)
    }
}

/// Verified upstream SAML logout identifiers bound to one browser session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlLogoutContext {
    pub subject: SamlLogoutSubject,
    pub connector: String,
    pub revision: u64,
}

/// Session-specific identity from a verified signed SAML assertion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SamlLogoutSubject {
    pub name_id: String,
    pub format: Option<String>,
    pub name_qualifier: Option<String>,
    pub sp_name_qualifier: Option<String>,
    pub sp_provided_id: Option<String>,
    pub session_index: String,
}

/// Immutable, possession-derived authentication facts accepted by an Auth flow.
#[derive(Debug, Clone)]
pub struct AuthContext {
    inner: Arc<AuthContextInner>,
}

#[derive(Debug, Clone)]
struct AuthContextInner {
    identity: Identity,
    certificate: Option<CertIdentity>,
    certificate_fingerprint: Option<String>,
    certificate_der: Option<Arc<[u8]>>,
    connector_id: String,
    connector_revision: Option<u64>,
    authentication_methods: Vec<String>,
    oidc_subject_binding: Option<String>,
    saml_subject_binding: Option<String>,
    saml_logout: Option<SamlLogoutContext>,
    source_binding: String,
    source_ip: Option<IpAddr>,
    expires_at: SystemTime,
    flow_id: String,
    grant_id: Option<String>,
    source_identity: Option<Identity>,
    source_expires_at: SystemTime,
}

impl AuthContext {
    pub(crate) fn from_flow(
        facts: grants::AcceptedContextFacts,
        source: Option<grants::AcceptedContextFacts>,
    ) -> Self {
        let source_identity = source.as_ref().map(|facts| facts.identity.clone());
        let source_expires_at = source
            .as_ref()
            .map_or(facts.expires_at, |facts| facts.expires_at);
        Self {
            inner: Arc::new(AuthContextInner {
                identity: facts.identity,
                certificate: None,
                certificate_fingerprint: None,
                certificate_der: None,
                connector_id: facts.connector_id,
                connector_revision: facts.connector_revision,
                authentication_methods: facts.authentication_methods,
                oidc_subject_binding: facts.oidc_subject_binding,
                saml_subject_binding: facts.saml_subject_binding,
                saml_logout: facts.saml_logout,
                source_binding: facts.source_binding,
                source_ip: facts.source_ip,
                flow_id: facts.flow_id,
                grant_id: facts.grant_id,
                expires_at: facts.expires_at,
                source_identity,
                source_expires_at,
            }),
        }
    }

    fn from_certificate(
        cert: CertIdentity,
        certificate_der: &[u8],
        source_ip: Option<IpAddr>,
        source_binding: String,
    ) -> Self {
        let identity = cert.identity.clone();
        let expires_at = cert.not_after;
        Self {
            inner: Arc::new(AuthContextInner {
                identity,
                certificate: Some(cert),
                certificate_fingerprint: Some(hex::encode(
                    ring::digest::digest(&ring::digest::SHA256, certificate_der).as_ref(),
                )),
                certificate_der: Some(Arc::from(certificate_der)),
                connector_id: "tls".to_string(),
                connector_revision: None,
                authentication_methods: vec!["tls-client-certificate".to_string()],
                oidc_subject_binding: None,
                saml_subject_binding: None,
                saml_logout: None,
                source_binding,
                source_ip,
                flow_id: "tls".to_string(),
                grant_id: None,
                expires_at,
                source_identity: None,
                source_expires_at: expires_at,
            }),
        }
    }

    pub fn identity(&self) -> &Identity {
        &self.inner.identity
    }
    pub fn certificate(&self) -> Option<&CertIdentity> {
        self.inner.certificate.as_ref()
    }
    /// SHA-256 fingerprint of the verified peer leaf DER, when this context came from TLS.
    pub fn certificate_fingerprint(&self) -> Option<&str> {
        self.inner.certificate_fingerprint.as_deref()
    }

    /// The attested certificate's public DER, retained for forwarding and scoped re-verification.
    /// These bytes alone cannot create authenticated provenance.
    pub fn certificate_der(&self) -> Option<&[u8]> {
        self.inner.certificate_der.as_deref()
    }

    /// Recheck the attested certificate against an authoritative current issuer view. This cannot
    /// create provenance from a caller-supplied certificate or extend the source transport deadline.
    pub fn verify_issuer(&self, ca_pems: &[String]) -> Result<()> {
        let now = SystemTime::now();
        if now >= self.expires_at() || now >= self.source_expires_at() {
            return Err(Error::unauthenticated("authenticated source expired"));
        }
        let der = self
            .inner
            .certificate_der
            .as_deref()
            .ok_or_else(|| Error::unauthenticated("authenticated certificate required"))?;
        verify_certificate_signature(der, ca_pems, now)
    }

    /// Bind a destination-signed application credential to its already authenticated root source.
    /// The destination CA authorizes mapped roles; it cannot change the source subject, resource,
    /// traits or session, escalate MFA, extend expiry, or turn the result into a reusable grant.
    pub fn for_destination_certificate(
        &self,
        certificate_der: &[u8],
        destination_ca_pems: &[String],
    ) -> Result<Self> {
        if SystemTime::now() >= self.expires_at().min(self.source_expires_at()) {
            return Err(Error::unauthenticated(
                "federation source authority expired",
            ));
        }
        let source = self
            .certificate()
            .ok_or_else(|| Error::unauthenticated("federation source certificate required"))?;
        let destination = source
            .route_to_cluster
            .as_deref()
            .filter(|cluster| !cluster.is_empty() && *cluster != source.cluster)
            .ok_or_else(|| Error::access_denied("source has no destination cluster"))?;
        let certificate = verify_certificate_der(certificate_der, destination_ca_pems)?;
        if certificate.cluster != destination
            || !source.route_to_app.as_ref().is_some_and(|route| {
                route.cluster == destination
                    && !route.name.is_empty()
                    && !route.session_id.is_empty()
            })
            || source.route_to_database.is_some()
            || source.renewable
            || source.bot_name.is_some()
            || source.bot_instance.is_some()
            || source.generation.is_some()
            || certificate.identity.username != self.identity().username
            || certificate.identity.traits != self.identity().traits
            || (certificate.identity.mfa_verified && !self.identity().mfa_verified)
            || certificate.not_after > self.expires_at().min(self.source_expires_at())
            || certificate.route_to_app.is_none()
            || certificate.route_to_app != source.route_to_app
            || certificate.route_to_cluster.is_some()
            || certificate.route_to_database.is_some()
            || certificate.renewable
            || certificate.bot_name.is_some()
            || certificate.bot_instance.is_some()
            || certificate.generation.is_some()
            || certificate.pinned_ip.is_some()
        {
            return Err(Error::access_denied(
                "destination certificate exceeds its authenticated federation source",
            ));
        }
        certificate.account_authority()?;
        let mut context = Self::from_certificate(
            certificate,
            certificate_der,
            self.source_ip(),
            self.source_binding().to_owned(),
        );
        let inner = Arc::make_mut(&mut context.inner);
        inner.source_identity = Some(self.source_identity().clone());
        inner.source_expires_at = self.source_expires_at();
        Ok(context)
    }

    /// Build attested source context only after this module verifies its certificate chain.
    fn from_verified_certificate(
        certificate: CertIdentity,
        certificate_der: &[u8],
        source_ip: Option<IpAddr>,
    ) -> Result<Self> {
        if certificate_der.is_empty() {
            return Err(Error::bad_parameter("verified certificate is empty"));
        }
        let source_binding = transport_source_binding(Some(certificate_der), source_ip);
        if let Some(pinned) = certificate.pinned_ip {
            if source_ip != Some(pinned) {
                return Err(Error::access_denied(
                    "peer source IP is not certificate-bound",
                ));
            }
        }
        if certificate.not_after <= SystemTime::now() {
            return Err(Error::unauthenticated("peer certificate expired"));
        }
        Ok(Self::from_certificate(
            certificate,
            certificate_der,
            source_ip,
            source_binding,
        ))
    }

    pub fn connector_id(&self) -> &str {
        &self.inner.connector_id
    }
    pub fn connector_revision(&self) -> Option<u64> {
        self.inner.connector_revision
    }
    pub fn authentication_methods(&self) -> &[String] {
        &self.inner.authentication_methods
    }
    pub fn oidc_subject_binding(&self) -> Option<&str> {
        self.inner.oidc_subject_binding.as_deref()
    }
    /// Return the verified upstream subject binding for delegated admission.
    /// Missing bindings are never reconstructed from a username or email.
    pub fn federated_subject_binding(&self) -> Option<&str> {
        self.inner
            .oidc_subject_binding
            .as_deref()
            .or(self.inner.saml_subject_binding.as_deref())
    }
    pub fn saml_subject_binding(&self) -> Option<&str> {
        self.inner.saml_subject_binding.as_deref()
    }
    pub fn saml_logout(&self) -> Option<&SamlLogoutContext> {
        self.inner.saml_logout.as_ref()
    }
    pub fn source_binding(&self) -> &str {
        &self.inner.source_binding
    }
    pub fn source_ip(&self) -> Option<IpAddr> {
        self.inner.source_ip
    }
    pub fn expires_at(&self) -> SystemTime {
        self.inner.expires_at
    }
    pub fn flow_id(&self) -> &str {
        &self.inner.flow_id
    }
    pub fn grant_id(&self) -> Option<&str> {
        self.inner.grant_id.as_deref()
    }
    pub fn source_identity(&self) -> &Identity {
        match &self.inner.source_identity {
            Some(identity) => identity,
            None => &self.inner.identity,
        }
    }
    pub fn source_expires_at(&self) -> SystemTime {
        self.inner.source_expires_at
    }

    pub fn attenuate_session(&self, identity: Identity, expires_at: SystemTime) -> Result<Self> {
        if self.inner.certificate.is_some() || self.inner.grant_id.is_some() {
            return Err(Error::access_denied(
                "only session contexts may be attenuated",
            ));
        }
        if identity.username != self.identity().username {
            return Err(Error::access_denied("session subject cannot change"));
        }
        if expires_at > self.expires_at() {
            return Err(Error::access_denied("session expiry cannot be extended"));
        }
        if identity.mfa_verified && !self.identity().mfa_verified {
            return Err(Error::access_denied("session cannot escalate MFA"));
        }
        if identity
            .roles
            .iter()
            .any(|role| !self.identity().roles.contains(role))
        {
            return Err(Error::access_denied("session cannot add roles"));
        }
        for (key, values) in &identity.traits {
            let Some(original_values) = self.identity().traits.get(key) else {
                return Err(Error::access_denied("session cannot add traits"));
            };
            if values.iter().any(|value| !original_values.contains(value)) {
                return Err(Error::access_denied("session cannot add trait values"));
            }
        }
        Ok(Self {
            inner: Arc::new(AuthContextInner {
                identity,
                certificate: None,
                certificate_fingerprint: None,
                certificate_der: None,
                connector_id: self.inner.connector_id.clone(),
                connector_revision: self.inner.connector_revision,
                authentication_methods: self.inner.authentication_methods.clone(),
                oidc_subject_binding: self.inner.oidc_subject_binding.clone(),
                saml_subject_binding: self.inner.saml_subject_binding.clone(),
                saml_logout: self.inner.saml_logout.clone(),
                source_binding: self.inner.source_binding.clone(),
                source_ip: self.inner.source_ip,
                expires_at,
                flow_id: self.inner.flow_id.clone(),
                grant_id: None,
                source_identity: self.inner.source_identity.clone(),
                source_expires_at: self.inner.source_expires_at,
            }),
        })
    }

    /// Return a context whose authorization and source bounds are no later than `deadline`.
    pub fn shorten_deadline(&self, deadline: SystemTime) -> Self {
        let mut inner = (*self.inner).clone();
        inner.expires_at = inner.expires_at.min(deadline);
        inner.source_expires_at = inner.source_expires_at.min(deadline);
        Self {
            inner: Arc::new(inner),
        }
    }
}

/// Provenance captured from a completed TLS handshake. It can carry no client-controlled headers.
#[derive(Debug, Clone)]
pub struct TransportContext {
    auth: Option<AuthContext>,
    source_ip: Option<IpAddr>,
    source_binding: String,
    /// The earliest authority/trust deadline attached to this transport.
    trust_cutoff: Option<SystemTime>,
}

impl TransportContext {
    pub fn from_tls(connection: &ServerConnection, source_ip: Option<IpAddr>) -> Result<Self> {
        if connection.is_handshaking() {
            return Err(Error::unauthenticated("TLS handshake incomplete"));
        }
        let cert_der = connection
            .peer_certificates()
            .and_then(|certs| certs.first());
        let source_binding =
            transport_source_binding(cert_der.map(|cert| cert.as_ref()), source_ip);
        let auth = cert_der
            .map(|der| {
                let cert = parse_cert_der(der.as_ref())?;
                if let Some(pinned) = cert.pinned_ip {
                    if source_ip != Some(pinned) {
                        return Err(Error::access_denied(
                            "peer source IP is not certificate-bound",
                        ));
                    }
                }
                Ok(AuthContext::from_certificate(
                    cert,
                    der.as_ref(),
                    source_ip,
                    source_binding.clone(),
                ))
            })
            .transpose()?;
        if let Some(context) = &auth {
            if context.expires_at() <= SystemTime::now() {
                return Err(Error::unauthenticated("peer certificate expired"));
            }
        }
        Ok(Self {
            auth,
            source_ip,
            source_binding,
            trust_cutoff: None,
        })
    }
    /// Build transport provenance from a certificate whose chain and hostname were verified by an
    /// external trust boundary. No certificate parsing or grant decoding is sufficient by itself:
    /// Verify and construct transport provenance from an attested certificate DER.
    pub fn from_verified_der(
        certificate_der: &[u8],
        ca_pems: &[String],
        source_ip: Option<IpAddr>,
    ) -> Result<Self> {
        let certificate = verify_certificate_der(certificate_der, ca_pems)?;
        let auth = AuthContext::from_verified_certificate(certificate, certificate_der, source_ip)?;
        let source_binding = auth.source_binding().to_owned();
        Ok(Self {
            auth: Some(auth),
            source_ip,
            source_binding,
            trust_cutoff: None,
        })
    }

    pub fn auth_context(&self) -> Option<&AuthContext> {
        self.auth.as_ref()
    }
    pub fn source_ip(&self) -> Option<IpAddr> {
        self.source_ip
    }
    pub fn source_binding(&self) -> &str {
        &self.source_binding
    }

    /// Derive a browser-flow binding from verified transport provenance and its opaque cookie nonce.
    pub fn browser_binding(&self, nonce: &str) -> Result<String> {
        if nonce.len() != 64
            || !nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::bad_parameter(
                "browser binding nonce must be 64 lowercase hex characters",
            ));
        }
        let mut input = Vec::with_capacity(32 + 8 + self.source_binding.len() + nonce.len());
        input.extend_from_slice(b"pathwarden-browser-binding-v1\0");

        input.extend_from_slice(&(self.source_binding.len() as u64).to_be_bytes());
        input.extend_from_slice(self.source_binding.as_bytes());
        input.extend_from_slice(nonce.as_bytes());
        Ok(hex::encode(
            ring::digest::digest(&ring::digest::SHA256, &input).as_ref(),
        ))
    }
    /// Shorten this transport's trust bound. Deadlines are one-way: a caller cannot extend trust.
    pub fn shorten_trust_cutoff(mut self, deadline: SystemTime) -> Result<Self> {
        if deadline <= SystemTime::now() {
            return Err(Error::unauthenticated("trust cutoff expired"));
        }
        if let Some(existing) = self.trust_cutoff {
            if deadline > existing {
                return Err(Error::access_denied("trust cutoff cannot be extended"));
            }
        }
        self.auth = self.auth.as_ref().map(|ctx| ctx.shorten_deadline(deadline));
        self.trust_cutoff = Some(self.trust_cutoff.map_or(deadline, |old| old.min(deadline)));
        Ok(self)
    }

    pub fn trust_cutoff(&self) -> Option<SystemTime> {
        self.trust_cutoff
    }

    /// Verify the attached trust bound at `now`.
    pub fn check_trust(&self, now: SystemTime) -> Result<()> {
        if let Some(deadline) = self.trust_cutoff {
            if now >= deadline {
                return Err(Error::unauthenticated("transport trust cutoff expired"));
            }
        }
        if let Some(auth) = &self.auth {
            if now >= auth.expires_at() || now >= auth.source_expires_at() {
                return Err(Error::unauthenticated("transport source expired"));
            }
        }
        Ok(())
    }

    /// Return the verified peer leaf certificate DER, if one was presented.
    pub fn peer_certificate_der(&self) -> Option<&[u8]> {
        self.auth.as_ref()?.inner.certificate_der.as_deref()
    }
}
/// SHA-256 fingerprint of a certificate's DER encoding, lowercase hexadecimal.
pub fn certificate_fingerprint(der: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, der).as_ref())
}
/// Verify a leaf against the current cluster TLS roots before decoding its signed extensions.
/// This verifies the credential, not peer possession or transport/IP provenance; it does not
/// construct an [`AuthContext`].
pub fn verify_certificate_der(der: &[u8], ca_pems: &[String]) -> Result<CertIdentity> {
    verify_certificate_der_at(der, ca_pems, SystemTime::now())
}

/// Verify a leaf against the current cluster TLS roots at the caller's time.
pub fn verify_certificate_der_at(
    der: &[u8],
    ca_pems: &[String],
    now: SystemTime,
) -> Result<CertIdentity> {
    verify_certificate_signature(der, ca_pems, now)?;
    parse_cert_der(der)
}

fn verify_certificate_signature(
    der: &[u8],
    ca_pems: &[String],
    now: SystemTime,
) -> Result<()> {
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::server::WebPkiClientVerifier;
    use std::io::Cursor;
    let mut roots = rustls::RootCertStore::empty();
    for pem in ca_pems {
        for cert in rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes())) {
            roots
                .add(cert.map_err(Error::bad_parameter)?)
                .map_err(Error::bad_parameter)?;
        }
    }
    if roots.is_empty() {
        return Err(Error::unavailable("cluster TLS roots are empty"));
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(
        roots.into(),
        pw_tls::crypto_provider(),
    )
    .build()
    .map_err(Error::bad_parameter)?;
    let unix_duration = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::bad_parameter("certificate verification time is before Unix epoch"))?;
    verifier
        .verify_client_cert(
            &CertificateDer::from(der),
            &[],
            UnixTime::since_unix_epoch(unix_duration),
        )
        .map_err(|error| {
            Error::unauthenticated(format!("certificate verification failed: {error}"))
        })?;
    Ok(())
}

fn transport_source_binding(cert_der: Option<&[u8]>, source_ip: Option<IpAddr>) -> String {
    let fingerprint = cert_der
        .map(certificate_fingerprint)
        .unwrap_or_else(|| "anonymous".to_string());
    format!(
        "pathwarden-transport-v1:{fingerprint}:{}",
        source_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string())
    )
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
    let mut host_binding = None;
    let mut bot_instance = None;
    let mut generation = None;
    let mut mfa_verified = false;
    let mut subject_authority: Option<Vec<pw_backend::Condition>> = None;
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
            OID_HOST_BINDING => {
                let binding: HostBinding = serde_json::from_slice(ext.value)
                    .map_err(|_| Error::bad_parameter("invalid host binding extension"))?;
                binding.validate(&username)?;
                if host_binding.replace(binding).is_some() {
                    return Err(Error::bad_parameter("duplicate host binding extension"));
                }
            }
            OID_SUBJECT_AUTHORITY => {
                let conditions: Vec<pw_backend::Condition> = serde_json::from_slice(ext.value)
                    .map_err(|_| Error::bad_parameter("invalid account authority extension"))?;
                if conditions.iter().any(|condition| {
                    pw_locks::revocation::subject_epoch_condition(condition).is_none()
                }) {
                    return Err(Error::bad_parameter(
                        "noncanonical account authority extension",
                    ));
                }
                if subject_authority.replace(conditions).is_some() {
                    return Err(Error::bad_parameter(
                        "duplicate account authority extension",
                    ));
                }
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
        host_binding,
        generation,
        not_after,
        subject_authority: subject_authority.unwrap_or_default(),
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
    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
    fn transport_rejects_incomplete_tls_handshake() -> TestResult {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let cert = rcgen::generate_simple_self_signed(vec!["transport.test".to_string()])?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let config = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(Error::internal)?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
            )?;
        let connection = rustls::ServerConnection::new(Arc::new(config))?;
        let result = TransportContext::from_tls(&connection, None);
        assert!(result.is_err());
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
    fn account_authority_requires_the_certificates_own_epoch() -> TestResult {
        let authority = serde_json::to_vec(&[pw_backend::Condition::Absent {
            key: pw_locks::revocation::subject_key("another-account"),
        }])?;
        let der = cert_with_exts(&[(OID_SUBJECT_AUTHORITY, authority)])?;
        assert!(parse_cert_der(&der)?.account_authority().is_err());
        Ok(())
    }

    #[test]
    fn account_authority_rejects_presence_without_a_generation() -> TestResult {
        let authority = serde_json::to_vec(&[pw_backend::Condition::Present {
            key: pw_locks::revocation::subject_key("bot-1"),
        }])?;
        let der = cert_with_exts(&[(OID_SUBJECT_AUTHORITY, authority)])?;
        assert!(parse_cert_der(&der).is_err());
        Ok(())
    }

    #[test]
    fn duplicate_account_authority_extensions_are_rejected() -> TestResult {
        let authority = serde_json::to_vec(&[pw_backend::Condition::Absent {
            key: pw_locks::revocation::subject_key("bot-1"),
        }])?;
        let der = cert_with_exts(&[
            (OID_SUBJECT_AUTHORITY, authority.clone()),
            (OID_SUBJECT_AUTHORITY, authority),
        ])?;
        assert!(parse_cert_der(&der).is_err());
        Ok(())
    }

    #[test]
    fn legacy_roles_decode_without_granting_account_authority() -> TestResult {
        // Legacy metadata remains inspectable but cannot bypass the account-epoch cutover.
        let der = cert_with_exts(&[
            (OLD_OID_ROLES, serde_json::to_vec(&vec!["ops".to_string()])?),
            (OLD_OID_RENEWABLE, vec![1u8]),
            (OLD_OID_BOT_NAME, b"legacybot".to_vec()),
        ])?;
        let id = parse_cert_der(&der)?;
        assert_eq!(id.identity.roles, vec!["ops".to_string()]);
        assert!(id.renewable);
        assert_eq!(id.bot_name.as_deref(), Some("legacybot"));
        assert!(id.account_authority().is_err());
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

    fn test_transport(source_binding: &str) -> TransportContext {
        TransportContext {
            auth: None,
            source_ip: None,
            source_binding: source_binding.to_string(),
            trust_cutoff: None,
        }
    }

    #[test]
    fn browser_binding_is_stable_for_transport_and_nonce() -> TestResult {
        let transport = test_transport("pathwarden-transport-v1:cert:192.0.2.1");
        let first = transport.browser_binding(&"ab".repeat(32))?;
        let second = transport.browser_binding(&"ab".repeat(32))?;
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        Ok(())
    }

    #[test]
    fn browser_binding_changes_for_nonce_and_transport_binding() -> TestResult {
        let nonce = "ab".repeat(32);
        let transport = test_transport("pathwarden-transport-v1:cert:192.0.2.1");
        assert_ne!(
            transport.browser_binding(&nonce)?,
            transport.browser_binding(&format!("{}0", &nonce[..63]))?
        );

        let cert_a = transport_source_binding(Some(b"cert-a"), Some("192.0.2.1".parse()?));
        let cert_b = transport_source_binding(Some(b"cert-b"), Some("192.0.2.1".parse()?));
        let ip_b = transport_source_binding(Some(b"cert-a"), Some("192.0.2.2".parse()?));
        let transport = test_transport(&cert_a);
        assert_ne!(
            transport.browser_binding(&nonce)?,
            test_transport(&cert_b).browser_binding(&nonce)?
        );
        assert_ne!(
            transport.browser_binding(&nonce)?,
            test_transport(&ip_b).browser_binding(&nonce)?
        );
        Ok(())
    }

    #[test]
    fn browser_binding_rejects_noncanonical_nonce() {
        let transport = test_transport("pathwarden-transport-v1:anonymous:198.51.100.4");
        let invalid = [
            String::new(),
            "a".repeat(63),
            "A".repeat(64),
            "a".repeat(65),
            format!("{}g", "a".repeat(63)),
        ];
        for nonce in &invalid {
            assert!(
                transport.browser_binding(nonce).is_err(),
                "nonce should be rejected: {nonce:?}"
            );
        }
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
