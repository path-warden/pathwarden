//! Shared auth API client over ALPN `pathward-auth` with configured CA trust.
//!
//! Non-proxy services reach the auth API only via `proxy_addr`: this client dials it with ALPN
//! `pathward-auth` and speaks plain HTTP/1.1 over the resulting TLS connection (the proxy
//! TCP-proxies it to auth). Enrollment requires configured trust before sending a credential;
//! [`Client::set_ca`] replaces it only with a validated bundle obtained over an authenticated channel.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod recovery;
mod trust;
pub mod workload;
pub mod workload_enrollment;
pub mod workload_svid;

pub use recovery::RecoveryClient;
pub use trust::TrustEnrollment;

// Certificate verification is always configured from an explicit trust anchor.

use arc_swap::ArcSwap;
use pw_errs::{Error, Result};
use pw_lifecycle::{FailureClass, IdentityFailure};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const ALPN_AUTH: &[u8] = b"pathward-auth";
const DEFAULT_STAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Finite deadlines for each auth transport stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientTimeouts {
    pub connect: std::time::Duration,
    pub tls_handshake: std::time::Duration,
    pub request: std::time::Duration,
}

impl Default for ClientTimeouts {
    fn default() -> Self {
        Self {
            connect: DEFAULT_STAGE_TIMEOUT,
            tls_handshake: DEFAULT_STAGE_TIMEOUT,
            request: DEFAULT_STAGE_TIMEOUT,
        }
    }
}
/// Hash a domain and length-delimited binary components into a stable opaque identity.
pub fn operation_key(domain: &str, parts: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    hash.update((domain.len() as u64).to_be_bytes());
    hash.update(domain.as_bytes());
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    format!("{:x}", hash.finalize())
}

/// Canonical digests for one protected Pathway read.
pub fn pathway_read_digests(cluster: &str, id: &str) -> Result<(String, String)> {
    if cluster.is_empty()
        || id.is_empty()
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Error::bad_parameter("invalid Pathway target"));
    }
    let target = serde_json::to_vec(&("pathwarden:pathway:v1", cluster, id))
        .map_err(|error| Error::internal(format!("Pathway target encode: {error}")))?;
    Ok((
        hex::encode(Sha256::digest(target)),
        hex::encode(Sha256::digest(b"pathway.read")),
    ))
}


/// Deterministic identity for a typed join request.
pub fn join_operation_id(
    token: &str,
    target: &pw_join::JoinTarget,
    method: pw_join::JoinMethod,
) -> String {
    operation_key(
        "pathwarden.join",
        &[
            token.as_bytes(),
            method.as_str().as_bytes(),
            target.kind_name().as_bytes(),
            target.name().as_bytes(),
        ],
    )
}

/// A minimal HTTP response: status code and body bytes.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    /// Classify HTTP status without inspecting untrusted response text.
    ///
    /// Operation-specific adapters may refine configuration and identity failures, but must not
    /// downgrade a permanent result to transient based on the body.
    pub fn failure_class(&self) -> Option<FailureClass> {
        match self.status {
            200..=299 => None,
            408 | 425 | 500..=599 => Some(FailureClass::Transient),
            429 => Some(FailureClass::RateLimited { retry_after: None }),
            401 | 403 => Some(FailureClass::PermanentIdentity(
                IdentityFailure::AuthorizationDenied,
            )),
            400 | 404 | 405 | 422 => Some(FailureClass::PermanentConfiguration),
            409 => {
                if self.is_indeterminate() {
                    Some(FailureClass::PermanentIdentity(
                        IdentityFailure::OperationIndeterminate,
                    ))
                } else {
                    Some(FailureClass::ProtocolViolation)
                }
            }
            _ => Some(FailureClass::ProtocolViolation),
        }
    }

    fn is_indeterminate(&self) -> bool {
        serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()
            .and_then(|v| {
                v.get("code")
                    .and_then(serde_json::Value::as_str)
                    .map(|code| code == "operation_indeterminate")
            })
            .unwrap_or(false)
    }

    /// Map a non-2xx response to the matching [`Error`]; 2xx returns the body.
    pub fn into_result(self) -> Result<Vec<u8>> {
        match self.status {
            200..=299 => Ok(self.body),
            400 => Err(Error::bad_parameter(self.body_text())),
            401 => Err(Error::unauthenticated(self.body_text())),
            403 => Err(Error::access_denied(self.body_text())),
            404 => Err(Error::not_found(self.body_text())),
            409 => {
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&self.body) {
                    if value.get("code").and_then(serde_json::Value::as_str)
                        == Some("operation_indeterminate")
                    {
                        let id = value
                            .get("operation_id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("operation_indeterminate");
                        return Err(Error::indeterminate(id));
                    }
                }
                Err(Error::already_exists(self.body_text()))
            }
            503 => Err(Error::unavailable(self.body_text())),
            other => Err(Error::internal(format!("unexpected status {other}"))),
        }
    }
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

type ClientAuth = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Short-lived certificate material issued for a reviewed database session.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseCert {
    pub cert_pem: String,
    pub key_pem: String,
}

/// TLS identity returned by an authenticated renewal.
///
/// This type intentionally does not implement `Debug`: its private key is secret material.
#[derive(Clone, serde::Deserialize)]
pub struct IssuedIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub trust: TrustEnrollment,
}

/// Initial relay identity returned by an authorized node join.
///
/// This type intentionally does not implement `Debug`: its private key is secret material.
#[derive(Clone)]
pub struct JoinedRelayIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub trust: TrustEnrollment,
}
/// Explicit first-enrollment request for a pathways host.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostEnrollmentRequest {
    pub host_id: String,
    pub backend: String,
    pub labels: std::collections::BTreeMap<String, String>,
    pub profile_sha256: String,
    pub token: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLeaseResponse {
    pub lease: pw_identity::HostLease,
}

struct ClientSource {
    certificate: CertificateDer<'static>,
    expires: std::time::SystemTime,
    cluster: String,
}

struct ClientTrust {
    config: Arc<ClientConfig>,
    view: Option<pw_ca::TrustView>,
    source: Option<Arc<ClientSource>>,
}

impl ClientTrust {
    fn new(
        ca_pem: &[u8],
        client_auth: Option<ClientAuth>,
        protocol: &'static [u8],
        view: Option<pw_ca::TrustView>,
    ) -> Result<Self> {
        let config = build_config(ca_pem, &client_auth, protocol)?;
        let source = client_auth
            .and_then(|(chain, _)| chain.into_iter().next())
            .map(|certificate| {
                let identity = pw_identity::parse_cert_der(certificate.as_ref())?;
                Ok::<_, Error>(Arc::new(ClientSource {
                    certificate,
                    expires: identity.not_after,
                    cluster: identity.cluster,
                }))
            })
            .transpose()?;
        if let Some(view) = &view {
            view.check(std::time::SystemTime::now())?;
            if protocol != ALPN_AUTH
                || view.ca_type() != pw_ca::CaType::Tls
                || source
                    .as_ref()
                    .is_some_and(|source| source.cluster != view.cluster())
            {
                return Err(Error::access_denied(
                    "Auth identity and finite trust scope differ",
                ));
            }
        }
        Ok(Self {
            config: Arc::new(config),
            view,
            source,
        })
    }
}

fn identity_material(cert_pem: &str, key_pem: &str) -> Result<ClientAuth> {
    let mut chain = Vec::new();
    let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut cert_reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("client cert pem: {e}")))?);
    }
    if chain.is_empty() {
        return Err(Error::bad_parameter("client cert pem: no certificates"));
    }
    let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| Error::bad_parameter(format!("client key pem: {e}")))?
        .ok_or_else(|| Error::bad_parameter("client key pem: no private key"))?;
    Ok((chain, key))
}
/// Native delegated-action request bound to the authenticated profile.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeActionRequest {
    pub target_digest: String,
    pub action_digest: String,
    pub context: String,
    pub kind: String,
    pub requester_key: String,
    pub operation_id: Option<String>,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeActionStart {
    pub id: String,
    pub challenge: String,
    pub expires_at_unix: u64,
    pub signing_payload: Option<String>,
    pub subject_binding: String,
    pub session_id: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeActionStatus {
    pub id: String,
    pub status: String,
    pub expires_at_unix: u64,
}


/// The shared auth API client.
pub struct Client {
    proxy_addr: String,
    dial_address: Option<std::net::SocketAddr>,
    server_name: Option<ServerName<'static>>,
    config: ArcSwap<ClientTrust>,
    timeouts: ClientTimeouts,
    protocol: &'static [u8],
    clock: std::sync::Mutex<Option<std::time::SystemTime>>,
}

impl Client {
    /// Construct a client with mandatory certificate-chain trust.
    pub fn new(
        proxy_addr: impl Into<String>,
        client_auth: Option<ClientAuth>,
        ca_pem: &[u8],
    ) -> Result<Self> {
        Self::new_with_timeouts(proxy_addr, client_auth, ca_pem, ClientTimeouts::default())
    }
    /// Construct a client using a caller-held certificate and private key.
    pub fn new_with_identity_pem(
        proxy_addr: impl Into<String>,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &[u8],
    ) -> Result<Self> {
        Self::new(
            proxy_addr,
            Some(identity_material(cert_pem, key_pem)?),
            ca_pem,
        )
    }

    pub fn new_with_timeouts(
        proxy_addr: impl Into<String>,
        client_auth: Option<ClientAuth>,
        ca_pem: &[u8],
        timeouts: ClientTimeouts,
    ) -> Result<Self> {
        Self::new_with_protocol(proxy_addr, client_auth, ca_pem, timeouts, ALPN_AUTH, None)
    }

    fn new_with_protocol(
        proxy_addr: impl Into<String>,
        client_auth: Option<ClientAuth>,
        ca_pem: &[u8],
        timeouts: ClientTimeouts,
        protocol: &'static [u8],
        view: Option<pw_ca::TrustView>,
    ) -> Result<Self> {
        if timeouts.connect.is_zero()
            || timeouts.tls_handshake.is_zero()
            || timeouts.request.is_zero()
        {
            return Err(Error::bad_parameter(
                "auth client stage timeouts must be positive",
            ));
        }
        let snapshot = ClientTrust::new(ca_pem, client_auth, protocol, view)?;
        Ok(Client {
            proxy_addr: proxy_addr.into(),
            dial_address: None,
            server_name: None,
            config: ArcSwap::from_pointee(snapshot),
            timeouts,
            protocol,
            clock: std::sync::Mutex::new(Some(std::time::SystemTime::now())),
        })
    }
    /// Override only the TCP destination while retaining the logical Auth hostname for TLS SNI
    /// verification and the HTTP Host authority.
    pub fn with_dial_address(mut self, address: std::net::SocketAddr) -> Self {
        self.dial_address = Some(address);
        self
    }

    /// Pin the TLS verification name independently of the TCP destination.
    /// This does not change certificate-chain validation or the request authority.
    pub fn with_server_name(mut self, name: impl Into<String>) -> Result<Self> {
        self.server_name = Some(ServerName::try_from(name.into())
            .map_err(|error| Error::bad_parameter(format!("invalid TLS server name: {error}")))?);
        Ok(self)
    }

    /// Build a client that authenticates by presenting `cert_pem`/`key_pem` as its TLS client
    /// certificate (mTLS), verifying the proxy against `ca_pem`. This is the client half of the
    /// trusted-header model: the proxy CA-verifies the presented certificate and injects the verified
    /// identity downstream, so callers no longer send an `Authorization: Bearer` credential — proof of
    /// possession comes from the TLS handshake, not a copyable header (Requirement 1.3-1.4).
    pub fn with_identity(
        proxy_addr: impl Into<String>,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &[u8],
    ) -> Result<Self> {
        Self::with_identity_protocol(proxy_addr, cert_pem, key_pem, ca_pem, ALPN_AUTH, None)
    }

    pub fn with_trust_identity(
        proxy_addr: impl Into<String>,
        cert_pem: &str,
        key_pem: &str,
        view: pw_ca::TrustView,
    ) -> Result<Self> {
        view.check(std::time::SystemTime::now())?;
        if view.ca_type() != pw_ca::CaType::Tls {
            return Err(Error::bad_parameter("Auth transport requires TLS trust"));
        }
        let material = view.public_keys().concat();
        Self::with_identity_protocol(
            proxy_addr,
            cert_pem,
            key_pem,
            material.as_bytes(),
            ALPN_AUTH,
            Some(view),
        )
    }

    fn with_identity_protocol(
        proxy_addr: impl Into<String>,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &[u8],
        protocol: &'static [u8],
        view: Option<pw_ca::TrustView>,
    ) -> Result<Self> {
        let identity = identity_material(cert_pem, key_pem)?;
        Self::new_with_protocol(
            proxy_addr,
            Some(identity),
            ca_pem,
            ClientTimeouts::default(),
            protocol,
            view,
        )
    }

    /// Upgrade to full verification against the cluster CA.
    pub fn set_ca(&self, ca_pem: &[u8]) -> Result<()> {
        let current = self.config.load_full();
        if current.view.is_some() {
            return Err(Error::access_denied(
                "finite Auth trust requires a signed replacement",
            ));
        }
        let mut config = build_config(ca_pem, &None, self.protocol)?;
        config.client_auth_cert_resolver = current.config.client_auth_cert_resolver.clone();
        let observed = self.config.compare_and_swap(
            &current,
            Arc::new(ClientTrust {
                config: Arc::new(config),
                view: None,
                source: current.source.clone(),
            }),
        );
        if !Arc::ptr_eq(&observed, &current) {
            return Err(Error::unavailable("Auth trust changed during replacement"));
        }
        Ok(())
    }

    pub fn set_trust(&self, view: pw_ca::TrustView) -> Result<()> {
        let current = self.config.load_full();
        self.check_trust_replacement(&current, &view)?;
        if current
            .source
            .as_ref()
            .is_some_and(|source| source.cluster != view.cluster())
        {
            return Err(Error::access_denied(
                "Auth identity and finite trust scope differ",
            ));
        }
        let mut config =
            build_config(view.public_keys().concat().as_bytes(), &None, self.protocol)?;
        config.client_auth_cert_resolver = current.config.client_auth_cert_resolver.clone();
        let replacement = Arc::new(ClientTrust {
            config: Arc::new(config),
            view: Some(view),
            source: current.source.clone(),
        });
        let observed = self.config.compare_and_swap(&current, replacement);
        if !Arc::ptr_eq(&observed, &current) {
            return Err(Error::unavailable("Auth trust changed during replacement"));
        }
        Ok(())
    }

    pub fn set_identity(
        &self,
        cert_pem: &str,
        key_pem: &str,
        view: pw_ca::TrustView,
    ) -> Result<()> {
        let current = self.config.load_full();
        self.check_trust_replacement(&current, &view)?;
        let material = view.public_keys().concat();
        let replacement = Arc::new(ClientTrust::new(
            material.as_bytes(),
            Some(identity_material(cert_pem, key_pem)?),
            self.protocol,
            Some(view),
        )?);
        let observed = self.config.compare_and_swap(&current, replacement);
        if !Arc::ptr_eq(&observed, &current) {
            return Err(Error::unavailable(
                "Auth identity changed during replacement",
            ));
        }
        Ok(())
    }

    fn check_trust_replacement(
        &self,
        current: &ClientTrust,
        view: &pw_ca::TrustView,
    ) -> Result<()> {
        view.check(self.observe_clock()?)?;
        if self.protocol != ALPN_AUTH || view.ca_type() != pw_ca::CaType::Tls {
            return Err(Error::bad_parameter(
                "live Auth trust requires the Auth TLS protocol",
            ));
        }
        if let Some(previous) = &current.view {
            previous.as_signed().check_replacement(view.as_signed())?;
        }
        Ok(())
    }

    fn observe_clock(&self) -> Result<std::time::SystemTime> {
        let mut previous = self
            .clock
            .lock()
            .map_err(|_| Error::unavailable("Auth client clock state unavailable"))?;
        let now = std::time::SystemTime::now();
        match *previous {
            Some(value) if now >= value => {
                *previous = Some(now);
                Ok(now)
            }
            _ => {
                *previous = None;
                Err(Error::access_denied("Auth client clock moved backwards"))
            }
        }
    }

    /// Ask the authenticated auth service to validate one exact durable audit release.
    pub async fn check_audit_release(
        &self,
        release: &pw_audit::ReleaseRef,
    ) -> Result<pw_audit::AuditReceipt> {
        let body = serde_json::to_vec(release)
            .map_err(|e| Error::bad_parameter(format!("release encode: {e}")))?;
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/audit/releases/check",
                &body,
                &[("content-type", "application/json")],
            )
            .await?;
        let bytes = response.into_result()?;
        serde_json::from_slice(&bytes)
            .map_err(|e| Error::internal(format!("audit release decode: {e}")))
    }

    /// Perform a request, returning the parsed response.
    pub async fn do_req(&self, method: http::Method, path: &str, body: &[u8]) -> Result<Response> {
        self.do_with_headers(method, path, body, &[]).await
    }

    /// Start one native delegated approval using the authenticated profile.
    pub async fn native_action_start(
        &self,
        request: &NativeActionRequest,
    ) -> Result<NativeActionStart> {
        let body = serde_json::to_vec(request)
            .map_err(|e| Error::bad_parameter(format!("native action encode: {e}")))?;
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/actions/native/start",
                &body,
                &[("content-type", "application/json")],
            )
            .await?
            .into_result()?;
        serde_json::from_slice(&response)
            .map_err(|e| Error::unavailable(format!("native action start response: {e}")))
    }

    /// Poll exactly one native action; the ID is never taken from a response body.
    pub async fn native_action_status(&self, id: &str) -> Result<NativeActionStatus> {
        if id.trim().is_empty() || id.contains('/') {
            return Err(Error::bad_parameter("invalid native action id"));
        }
        let response = self
            .do_req(
                http::Method::GET,
                &format!("/auth/v1/actions/native/{id}"),
                &[],
            )
            .await?
            .into_result()?;
        let status: NativeActionStatus = serde_json::from_slice(&response)
            .map_err(|e| Error::unavailable(format!("native action status response: {e}")))?;
        if status.id != id {
            return Err(Error::access_denied("native action response ID mismatch"));
        }
        Ok(status)
    }

    /// Cancel one exact native action. Callers should invoke this on interruption.
    pub async fn native_action_cancel(&self, id: &str) -> Result<()> {
        if id.trim().is_empty() || id.contains('/') {
            return Err(Error::bad_parameter("invalid native action id"));
        }
        let body = serde_json::to_vec(&serde_json::json!({ "id": id }))
            .map_err(|e| Error::bad_parameter(format!("native action cancel encode: {e}")))?;
        self.do_with_headers(
            http::Method::POST,
            "/auth/v1/actions/native/cancel",
            &body,
            &[("content-type", "application/json")],
        )
        .await?
        .into_result()
        .map(|_| ())
    }

    /// Verify that a start response signs the exact request sent by this client.
    pub fn verify_native_signing_payload(
        start: &NativeActionStart,
        request: &NativeActionRequest,
    ) -> Result<Vec<u8>> {
        let encoded = start
            .signing_payload
            .as_deref()
            .ok_or_else(|| Error::access_denied("native action omitted signing payload"))?;
        let bytes = hex::decode(encoded)
            .map_err(|_| Error::access_denied("native action signing payload is not hex"))?;
        let tuple: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::access_denied("native action signing payload is invalid"))?;
        let values = tuple
            .as_array()
            .ok_or_else(|| Error::access_denied("native action signing payload shape mismatch"))?;
        if values.len() != 4
            || values[0] != "pathwarden:delegated-action:v1"
            || values[1] != start.id
            || values[2] != start.challenge
        {
            return Err(Error::access_denied(
                "native action signing payload domain or challenge mismatch",
            ));
        }
        let sent = serde_json::to_value(request)
            .map_err(|_| Error::internal("native action request encode"))?;
        let signed = values[3]
            .as_object()
            .ok_or_else(|| Error::access_denied("native action request shape mismatch"))?;
        let sent = sent
            .as_object()
            .ok_or_else(|| Error::internal("native action request shape mismatch"))?;
        for key in [
            "target_digest",
            "action_digest",
            "context",
            "kind",
            "requester_key",
            "operation_id",
            "ttl_secs",
        ] {
            if signed.get(key) != sent.get(key) {
                return Err(Error::access_denied(format!(
                    "native action signing payload drift in {key}"
                )));
            }
        }
        Ok(bytes)
    }

    /// Perform a request with extra headers (e.g. `Authorization`).
    pub async fn do_with_headers(
        &self,
        method: http::Method,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<Response> {
        let snapshot = self.config.load_full();
        self.do_with_snapshot(method, path, body, headers, snapshot)
            .await
    }

    async fn do_with_snapshot(
        &self,
        method: http::Method,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
        snapshot: Arc<ClientTrust>,
    ) -> Result<Response> {
        let now = self.observe_clock()?;
        let mut deadline = snapshot.source.as_ref().map(|source| source.expires);
        if let Some(view) = &snapshot.view {
            view.check(now)?;
            deadline =
                Some(deadline.map_or(view.valid_until(), |source| source.min(view.valid_until())));
        }
        let request =
            self.request_with_config(method, path, body, headers, snapshot.config.clone());
        let response = if let Some(deadline) = deadline {
            let remaining = deadline
                .duration_since(now)
                .ok()
                .filter(|duration| !duration.is_zero())
                .ok_or_else(|| Error::unauthenticated("Auth source or trust expired"))?;
            tokio::select! {
                biased;
                _ = tokio::time::sleep(remaining) => return Err(Error::unauthenticated("Auth source or trust expired")),
                response = request => response?,
            }
        } else {
            request.await?
        };
        let now = self.observe_clock()?;
        if deadline.is_some_and(|deadline| now >= deadline) {
            return Err(Error::unauthenticated("Auth source or trust expired"));
        }
        if let Some(view) = &snapshot.view {
            view.check(now)?;
        }
        Ok(response)
    }

    async fn request_with_config(
        &self,
        method: http::Method,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
        config: Arc<ClientConfig>,
    ) -> Result<Response> {
        let host = self.proxy_addr.rsplit_once(':')
            .map(|(host, _)| host).unwrap_or(&self.proxy_addr);
        let server_name = match &self.server_name {
            Some(name) => name.clone(),
            None => {
                ServerName::try_from(host.to_owned())
                    .map_err(|error| Error::bad_parameter(format!("invalid server name {host}: {error}")))?
            }
        };

        let connector = TlsConnector::from(config);
        let tcp = tokio::time::timeout(self.timeouts.connect, async {
            match self.dial_address {
                Some(address) => TcpStream::connect(address).await,
                None => TcpStream::connect(&self.proxy_addr).await,
            }
        })
        .await
        .map_err(|_| Error::unavailable("auth TCP connect timed out"))?
        .map_err(|e| Error::unavailable(format!("dial {}: {e}", self.proxy_addr)))?;
        let mut tls = tokio::time::timeout(
            self.timeouts.tls_handshake,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| Error::unavailable("auth TLS handshake timed out"))?
        .map_err(pw_tls::transport_error)?;
        if self.protocol == pw_mux::ALPN_CA_RECOVERY
            && tls.get_ref().1.alpn_protocol() != Some(self.protocol)
        {
            return Err(Error::access_denied(
                "CA recovery requires its dedicated ALPN",
            ));
        }

        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            method.as_str(),
            path,
            host,
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        let request = async {
            tls.write_all(req.as_bytes())
                .await
                .map_err(pw_tls::transport_error)?;
            tls.write_all(body).await.map_err(pw_tls::transport_error)?;
            tls.flush().await.map_err(pw_tls::transport_error)?;
            let mut raw = Vec::new();
            tls.read_to_end(&mut raw)
                .await
                .map_err(pw_tls::transport_error)?;
            parse_response(&raw)
        };
        tokio::time::timeout(self.timeouts.request, request)
            .await
            .map_err(|_| Error::unavailable("auth request timed out"))?
    }

    pub async fn issue_database(
        &self,
        resource: &str,
        session_id: Option<&str>,
        ttl_secs: u64,
        operation_id: &str,
    ) -> Result<DatabaseCert> {
        self.issue_database_with_delegation(
            resource,
            session_id,
            ttl_secs,
            operation_id,
            None,
            &[],
        )
        .await
    }

    /// Issue a database credential using a previously approved, single-use step-up.
    pub async fn issue_database_with_delegation(
        &self,
        resource: &str,
        session_id: Option<&str>,
        ttl_secs: u64,
        operation_id: &str,
        challenge_id: Option<&str>,
        requester_signature: &[u8],
    ) -> Result<DatabaseCert> {
        let body = serde_json::json!({
            "resource": resource,
            "session_id": session_id.unwrap_or_default(),
            "ttl_secs": ttl_secs,
            "challenge_id": challenge_id,
            "requester_signature": requester_signature,
        });
        let body = serde_json::to_vec(&body)
            .map_err(|e| Error::internal(format!("database issuance encode: {e}")))?;
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/database",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", operation_id),
                ],
            )
            .await?
            .into_result()?;
        serde_json::from_slice(&response)
            .map_err(|e| Error::internal(format!("database issuance response: {e}")))
    }

    pub async fn renew_tls_identity(&self) -> std::result::Result<IssuedIdentity, FailureClass> {
        let snapshot = self.config.load_full();
        let predecessor = snapshot
            .source
            .as_ref()
            .ok_or(FailureClass::PermanentIdentity(
                IdentityFailure::InvalidIdentity,
            ))?;
        let previous_view = snapshot
            .view
            .clone()
            .ok_or(FailureClass::PermanentIdentity(
                IdentityFailure::InvalidIdentity,
            ))?;
        let body = serde_json::to_vec(&serde_json::json!({"renew": true}))
            .map_err(|_| FailureClass::ProtocolViolation)?;
        let key = operation_key(
            "pathwarden.issue_tls.renew",
            &[predecessor.certificate.as_ref(), &body],
        );
        let response = self
            .do_with_snapshot(
                http::Method::POST,
                "/auth/v1/issue/tls",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", &key),
                ],
                snapshot,
            )
            .await
            .map_err(FailureClass::from_error)?;
        let body = classified_body(response)?;
        let issued: IssuedIdentity =
            serde_json::from_slice(&body).map_err(|_| FailureClass::ProtocolViolation)?;
        let now = self.observe_clock().map_err(FailureClass::from_error)?;
        // The renewed enrollment must authenticate the already trusted view:
        // a self-consistent replacement recovery anchor is not sufficient.
        previous_view
            .as_signed()
            .clone()
            .verify(
                issued.trust.recovery_anchor(),
                previous_view.cluster(),
                pw_ca::CaType::Tls,
                now,
            )
            .map_err(FailureClass::from_error)?;
        let renewed_view = issued
            .trust
            .live_view(previous_view.cluster(), now)
            .map_err(FailureClass::from_error)?;
        previous_view
            .as_signed()
            .check_replacement(renewed_view.as_signed())
            .map_err(FailureClass::from_error)?;
        Ok(issued)
    }
    pub async fn enroll_host(
        &self,
        request: &HostEnrollmentRequest,
        operation_id: &str,
    ) -> std::result::Result<IssuedIdentity, FailureClass> {
        if request.host_id.is_empty()
            || request.backend.is_empty()
            || request.token.is_empty()
            || request.profile_sha256.len() != 64
        {
            return Err(FailureClass::PermanentConfiguration);
        }
        let body = serde_json::to_vec(request).map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/hosts/enroll",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", operation_id),
                ],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }

    pub async fn renew_host(
        &self,
        advance_generation: bool,
        operation_id: &str,
    ) -> std::result::Result<IssuedIdentity, FailureClass> {
        let body = serde_json::to_vec(&serde_json::json!({
            "advance_generation": advance_generation,
        }))
        .map_err(|_| FailureClass::ProtocolViolation)?;
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/hosts/renew",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", operation_id),
                ],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }

    pub async fn renew_host_lease(
        &self,
        operation_id: &str,
    ) -> std::result::Result<HostLeaseResponse, FailureClass> {
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/hosts/lease",
                b"{}",
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", operation_id),
                ],
            )
            .await
            .map_err(FailureClass::from_error)?;
        serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| FailureClass::ProtocolViolation)
    }

    /// Exchange an authorized typed join request for the initial renewable identity.
    pub async fn join_relay(
        &self,
        ctx: &pw_join::JoinCtx,
    ) -> std::result::Result<JoinedRelayIdentity, FailureClass> {
        ctx.validate()
            .map_err(|_| FailureClass::PermanentConfiguration)?;
        let body = serde_json::to_vec(ctx).map_err(|_| FailureClass::ProtocolViolation)?;
        let key = join_operation_id(&ctx.token, &ctx.target, ctx.method);
        let response = self
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/join",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", &key),
                ],
            )
            .await
            .map_err(FailureClass::from_error)?;
        let body = match response.status {
            401 => {
                return Err(FailureClass::PermanentIdentity(
                    IdentityFailure::InvalidToken,
                ))
            }
            403 => return Err(FailureClass::PermanentIdentity(IdentityFailure::DeniedJoin)),
            _ => classified_body(response)?,
        };
        #[derive(serde::Deserialize)]
        struct JoinedWire {
            cert_pem: String,
            key_pem: String,
            trust: TrustEnrollment,
        }
        let joined: JoinedWire =
            serde_json::from_slice(&body).map_err(|_| FailureClass::ProtocolViolation)?;
        let der = pw_ca::pem_to_der(&joined.cert_pem).map_err(FailureClass::from_error)?;
        let identity = pw_identity::parse_cert_der(&der).map_err(FailureClass::from_error)?;
        let view = joined
            .trust
            .live_view(
                &identity.cluster,
                self.observe_clock().map_err(FailureClass::from_error)?,
            )
            .map_err(FailureClass::from_error)?;
        Ok(JoinedRelayIdentity {
            cert_pem: joined.cert_pem,
            key_pem: joined.key_pem,
            ca_cert_pem: view.public_keys().concat(),
            trust: joined.trust,
        })
    }
}
fn classified_body(response: Response) -> std::result::Result<Vec<u8>, FailureClass> {
    if let Some(class) = response.failure_class() {
        return Err(class);
    }
    response
        .into_result()
        .map_err(|_| FailureClass::ProtocolViolation)
}

fn build_config(
    ca_pem: &[u8],
    client_auth: &Option<ClientAuth>,
    protocol: &'static [u8],
) -> Result<ClientConfig> {
    if ca_pem.is_empty() {
        return Err(Error::bad_parameter(
            "auth client CA trust anchor is required",
        ));
    }
    let builder = ClientConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?;
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::BufReader::new(ca_pem);
    let mut count = 0;
    for cert in rustls_pemfile::certs(&mut reader) {
        let cert = cert.map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| Error::bad_parameter(format!("ca add: {e}")))?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::bad_parameter(
            "auth client CA trust anchor has no certificates",
        ));
    }
    let verified = builder.with_root_certificates(roots);
    let mut config = match client_auth {
        Some((chain, key)) => {
            let key = key.clone_key();
            verified
                .with_client_auth_cert(chain.clone(), key)
                .map_err(|e| Error::internal(format!("client auth cert: {e}")))?
        }
        None => verified.with_no_client_auth(),
    };
    config.alpn_protocols = vec![protocol.to_vec()];
    Ok(config)
}

fn parse_response(raw: &[u8]) -> Result<Response> {
    let sep = b"\r\n\r\n";
    let split = raw
        .windows(sep.len())
        .position(|w| w == sep)
        .ok_or_else(|| Error::internal("malformed HTTP response (no header terminator)"))?;
    let head = &raw[..split];
    let body = raw[split + sep.len()..].to_vec();

    let first_line = head
        .split(|&b| b == b'\n')
        .next()
        .ok_or_else(|| Error::internal("empty HTTP response"))?;
    let line = String::from_utf8_lossy(first_line);
    // "HTTP/1.1 200 OK"
    let status_text = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| Error::internal(format!("bad status line: {line}")))?;
    let status = status_text
        .parse::<u16>()
        .map_err(|error| Error::internal(format!("bad status line {line}: {error}")))?;
    Ok(Response { status, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use std::io;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio_rustls::TlsAcceptor;

    fn server_cert() -> TestResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String)> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let cert_pem = cert.cert.pem();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key =
            PrivateKeyDer::try_from(cert.signing_key.serialize_der()).map_err(io::Error::other)?;
        Ok((vec![der], key, cert_pem))
    }

    async fn start_server(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> TestResult<(std::net::SocketAddr, JoinHandle<TestResult>)> {
        let mut config = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| io::Error::other(format!("TLS protocol versions: {error}")))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|error| io::Error::other(format!("TLS server certificate: {error}")))?;
        config.alpn_protocols = vec![ALPN_AUTH.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let mut tls = acceptor.accept(tcp).await?;
            let mut buf = [0u8; 1024];
            let bytes_read = tls.read(&mut buf).await?;
            if bytes_read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client closed before sending a request",
                )
                .into());
            }
            let body = b"{\"ok\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(resp.as_bytes()).await?;
            tls.write_all(body).await?;
            tls.shutdown().await?;
            Ok(())
        });
        Ok((addr, task))
    }

    #[tokio::test]
    async fn client_dials_alpn_and_reads_response() -> TestResult {
        let (chain, key, ca_pem) = server_cert()?;
        let (addr, server_task) = start_server(chain, key).await?;
        // proxy_addr host "localhost" resolves to 127.0.0.1 and matches the cert SAN + SNI.
        let client = Client::new(
            format!("localhost:{}", addr.port()),
            None,
            ca_pem.as_bytes(),
        )?;
        let resp = client
            .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
            .await?;
        server_task.await??;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ok\":true}");
        Ok(())
    }

    #[test]
    fn bootstrap_requires_configured_ca() {
        assert!(Client::new("localhost:443", None, &[]).is_err());
    }

    #[tokio::test]
    async fn wrong_configured_ca_blocks_join_transport() -> TestResult {
        let (chain, key, _server_ca) = server_cert()?;
        let (_wrong_chain, _wrong_key, wrong_ca) = server_cert()?;
        let (addr, server_task) = start_server(chain, key).await?;
        let client = Client::new(
            format!("localhost:{}", addr.port()),
            None,
            wrong_ca.as_bytes(),
        )?;
        let result = client
            .join_relay(&pw_join::JoinCtx {
                token: "secret".to_owned(),
                method: pw_join::JoinMethod::Token,
                target: pw_join::JoinTarget::Relay("n".to_owned()),
            })
            .await;
        assert!(matches!(
            result,
            Err(FailureClass::PermanentIdentity(
                IdentityFailure::InvalidIdentity
            ))
        ));
        assert!(
            server_task.await?.is_err(),
            "join never reaches HTTP admission"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejected_client_certificate_is_terminal_during_auth_request() -> TestResult {
        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let server_ca = server_cert.cert.pem();
        let config = pw_tls::server_config(
            &server_ca,
            &server_cert.signing_key.serialize_pem(),
            std::slice::from_ref(&server_ca),
            &[ALPN_AUTH],
        )?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            acceptor.accept(tcp).await
        });
        let rejected = rcgen::generate_simple_self_signed(vec!["untrusted-client".to_owned()])?;
        let client = Client::with_identity(
            format!("localhost:{}", address.port()),
            &rejected.cert.pem(),
            &rejected.signing_key.serialize_pem(),
            server_ca.as_bytes(),
        )?;
        assert!(matches!(
            client
                .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
                .await
                .map_err(FailureClass::from_error),
            Err(FailureClass::PermanentIdentity(
                IdentityFailure::InvalidIdentity
            ))
        ));
        assert!(server.await?.is_err());
        Ok(())
    }

    #[test]
    fn parse_response_extracts_status_and_body() -> TestResult {
        let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nlocked";
        let resp = parse_response(raw)?;
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, b"locked");
        assert!(matches!(resp.into_result(), Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn response_status_has_closed_retry_classification() {
        let cases = [
            (200, None),
            (408, Some(FailureClass::Transient)),
            (429, Some(FailureClass::RateLimited { retry_after: None })),
            (503, Some(FailureClass::Transient)),
            (400, Some(FailureClass::PermanentConfiguration)),
            (
                401,
                Some(FailureClass::PermanentIdentity(
                    IdentityFailure::AuthorizationDenied,
                )),
            ),
            (409, Some(FailureClass::ProtocolViolation)),
        ];
        for (status, expected) in cases {
            let response = Response {
                status,
                body: b"ignored".to_vec(),
            };
            assert_eq!(response.failure_class(), expected, "status {status}");
        }
    }

    #[test]
    fn indeterminate_conflict_is_terminal_and_safe() {
        let response = Response {
            status: 409,
            body: br#"{"code":"operation_indeterminate","operation_id":"op-1","fresh_authorization_required":true}"#.to_vec(),
        };
        assert_eq!(
            response.failure_class(),
            Some(FailureClass::PermanentIdentity(
                IdentityFailure::OperationIndeterminate
            ))
        );
        assert!(matches!(response.into_result(), Err(Error::Indeterminate(id)) if id == "op-1"));
    }

    #[test]
    fn native_signing_payload_rejects_operation_drift() -> TestResult {
        let request = NativeActionRequest {
            target_digest: "target-a".into(),
            action_digest: "action-a".into(),
            context: "exec".into(),
            kind: "ssh".into(),
            requester_key: "11".repeat(32),
            operation_id: Some("op-a".into()),
            ttl_secs: 30,
        };
        let signed = serde_json::json!([
            "pathwarden:delegated-action:v1",
            "a1.id",
            "challenge",
            request,
        ]);
        let start = NativeActionStart {
            id: "a1.id".into(),
            challenge: "challenge".into(),
            expires_at_unix: 1,
            signing_payload: Some(hex::encode(serde_json::to_vec(&signed)?)),
            subject_binding: "subject".into(),
            session_id: "session".into(),
        };
        let drifted = NativeActionRequest {
            target_digest: "target-a".into(),
            action_digest: "action-a".into(),
            context: "exec".into(),
            kind: "ssh".into(),
            requester_key: "11".repeat(32),
            operation_id: Some("op-b".into()),
            ttl_secs: 30,
        };
        assert!(Client::verify_native_signing_payload(&start, &request).is_ok());
        assert!(Client::verify_native_signing_payload(&start, &drifted).is_err());
        Ok(())
    }

    #[test]
    fn with_identity_rejects_empty_cert() -> TestResult {
        let ck = rcgen::generate_simple_self_signed(vec!["bot".to_string()])?;
        let key_pem = ck.signing_key.serialize_pem();
        let (_c, _k, ca_pem) = server_cert()?;
        assert!(matches!(
            Client::with_identity("localhost:443", "", &key_pem, ca_pem.as_bytes()),
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    /// Build a CA and a server cert signed by it, returning `(ca_pem, chain, key)`.
    fn ca_signed_server(
        sans: Vec<String>,
    ) -> TestResult<(String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let ca_key = KeyPair::generate()?;
        let mut cap = CertificateParams::new(Vec::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test CA");
        cap.distinguished_name = dn;
        cap.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = cap.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(cap, ca_key);
        let srv_key = KeyPair::generate()?;
        let srv = CertificateParams::new(sans)?.signed_by(&srv_key, &issuer)?;
        Ok((
            ca.pem(),
            vec![CertificateDer::from(srv.der().to_vec())],
            PrivateKeyDer::try_from(srv_key.serialize_der()).map_err(io::Error::other)?,
        ))
    }

    async fn start_stalled_server(
        stall_before_tls: bool,
    ) -> TestResult<(std::net::SocketAddr, JoinHandle<TestResult>)> {
        let (chain, key, _) = server_cert()?;
        let mut config = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| io::Error::other(format!("TLS protocol versions: {error}")))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|error| io::Error::other(format!("TLS server certificate: {error}")))?;
        config.alpn_protocols = vec![ALPN_AUTH.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            if stall_before_tls {
                std::future::pending::<()>().await;
            }
            let mut tls = acceptor.accept(tcp).await?;
            let mut request = [0_u8; 1024];
            let _bytes = tls.read(&mut request).await?;
            std::future::pending::<()>().await;
            Ok(())
        });
        Ok((addr, task))
    }

    #[tokio::test(start_paused = true)]
    async fn tls_and_request_stages_have_independent_deadlines() -> TestResult {
        let short = std::time::Duration::from_millis(10);
        let long = std::time::Duration::from_secs(60);
        for (stall_before_tls, timeouts) in [
            (
                true,
                ClientTimeouts {
                    connect: long,
                    tls_handshake: short,
                    request: long,
                },
            ),
            (
                false,
                ClientTimeouts {
                    connect: long,
                    tls_handshake: long,
                    request: short,
                },
            ),
        ] {
            let (addr, server) = start_stalled_server(stall_before_tls).await?;
            let client = match Client::new_with_timeouts(
                format!("localhost:{}", addr.port()),
                None,
                b"invalid",
                timeouts,
            ) {
                Ok(client) => client,
                Err(_) => {
                    server.abort();
                    continue;
                }
            };
            assert!(client
                .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
                .await
                .is_err());
            server.abort();
            let _stopped = server.await;
        }
        Ok(())
    }

    #[test]
    fn client_rejects_unbounded_stage_configuration() {
        let valid = std::time::Duration::from_secs(1);
        for timeouts in [
            ClientTimeouts {
                connect: std::time::Duration::ZERO,
                tls_handshake: valid,
                request: valid,
            },
            ClientTimeouts {
                connect: valid,
                tls_handshake: std::time::Duration::ZERO,
                request: valid,
            },
            ClientTimeouts {
                connect: valid,
                tls_handshake: valid,
                request: std::time::Duration::ZERO,
            },
        ] {
            assert!(
                Client::new_with_timeouts("localhost:443", None, b"invalid", timeouts).is_err()
            );
        }
    }

    #[tokio::test]
    async fn set_ca_pins_every_cert_in_a_bundle_for_rotation_grace() -> TestResult {
        // Rotation grace: two active CAs. The server presents a cert signed by the *second*. A client
        // that pins the concatenated bundle must still trust it — the regression guard for the
        // first-cert-only pinning bug the agents had (Requirement 10.2).
        let (ca_old_pem, _c, _k) = ca_signed_server(vec!["old".to_string()])?;
        let (ca_new_pem, chain, key) = ca_signed_server(vec!["localhost".to_string()])?;
        let (addr, server_task) = start_server(chain, key).await?;
        let client = Client::new(
            format!("localhost:{}", addr.port()),
            None,
            ca_new_pem.as_bytes(),
        )?;
        client.set_ca(format!("{ca_new_pem}\n{ca_old_pem}").as_bytes())?;
        let resp = client
            .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
            .await?;
        server_task.await??;
        assert_eq!(
            resp.status, 200,
            "server cert signed by the 2nd active CA must be trusted"
        );
        Ok(())
    }
}
