//! Versioned, bounded guest bootstrap documents.
//!
//! The document is deliberately self-contained: it carries the delegated identity and its finite
//! recovery enrollment, while `tls_ca_pin` binds that enrollment to the signed TLS trust view that
//! was live when the document was produced.

use crate::InjectedIdentity;
use pw_errs::{Error, Result};
use pw_identity::{verify_certificate_der, CertIdentity, RouteToApp};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

pub const BOOTSTRAP_VERSION: u8 = 1;
pub const MAX_BOOTSTRAP_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestBootstrap {
    pub version: u8,
    pub audience: String,
    pub expires_at: SystemTime,
    pub identity: InjectedIdentity,
    /// Lowercase SHA-256 of the canonical signed TLS trust view JSON.
    pub tls_ca_pin: String,
}

impl std::fmt::Debug for GuestBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestBootstrap")
            .field("version", &self.version)
            .field("audience", &self.audience)
            .field("expires_at", &self.expires_at)
            .field("identity", &"[redacted]")
            .field("tls_ca_pin", &self.tls_ca_pin)
            .finish()
    }
}

impl GuestBootstrap {
    /// Build a document from the identity, validating its signed leaf and finite TLS trust view.
    pub fn from_identity(identity: InjectedIdentity) -> Result<Self> {
        let der = pw_ca::pem_to_der(&identity.cert_pem)?;
        let parsed = pw_identity::parse_cert_der(&der)?;
        let now = SystemTime::now();
        let view = identity.trust.live_view(&parsed.cluster, now)?;
        let cert = verify_certificate_der(&der, view.public_keys())?;
        validate_identity(&identity, &cert, &parsed.cluster, now)?;
        let audience = format!("pathway/{}", identity.pathway_id);
        if cert.route_to_app.as_ref().map(|r| r.name.as_str()) != Some(audience.as_str()) {
            return Err(Error::access_denied("certificate audience does not match pathway"));
        }
        let expires_at = cert.not_after;
        let tls_ca_pin = trust_pin(view.as_signed())?;
        Ok(Self { version: BOOTSTRAP_VERSION, audience, expires_at, identity, tls_ca_pin })
    }

    /// Serialize the exact bytes that must be placed in MMDS.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        // MMDS parses and reserializes JSON; hash canonical object ordering, not struct order.
        let value = serde_json::to_value(self)
            .map_err(|e| Error::internal(format!("encode guest bootstrap: {e}")))?;
        let bytes = serde_json::to_vec(&value)
            .map_err(|e| Error::internal(format!("encode guest bootstrap: {e}")))?;
        if bytes.len() > MAX_BOOTSTRAP_BYTES {
            return Err(Error::bad_parameter("guest bootstrap exceeds size limit"));
        }
        Ok(bytes)
    }

    /// SHA-256 digest of exact serialized bytes, lowercase hexadecimal.
    pub fn digest(bytes: &[u8]) -> Result<String> {
        if bytes.len() > MAX_BOOTSTRAP_BYTES {
            return Err(Error::bad_parameter("guest bootstrap exceeds size limit"));
        }
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    /// Validate exact bytes and all signed identity bindings before a proxy dial.
    pub fn validate(bytes: &[u8], expected_digest: &str, pathway_id: &str, generation: &str) -> Result<Self> {
        if bytes.len() > MAX_BOOTSTRAP_BYTES {
            return Err(Error::bad_parameter("guest bootstrap exceeds size limit"));
        }
        let digest = Self::digest(bytes)?;
        if expected_digest.len() != 64 || !expected_digest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) || digest != expected_digest {
            return Err(Error::unauthenticated("bootstrap digest mismatch"));
        }
        let document: Self = serde_json::from_slice(bytes)
            .map_err(|e| Error::bad_parameter(format!("invalid guest bootstrap: {e}")))?;
        let now = SystemTime::now();
        if document.version != BOOTSTRAP_VERSION || document.identity.pathway_id != pathway_id || document.identity.generation != generation {
            return Err(Error::access_denied("bootstrap metadata mismatch"));
        }
        if document.audience != format!("pathway/{pathway_id}") || now >= document.expires_at {
            return Err(Error::unauthenticated("bootstrap expired or audience mismatch"));
        }
        validate_address(&document.identity.proxy_addr, &document.identity.proxy_sni)?;
        let der = pw_ca::pem_to_der(&document.identity.cert_pem)?;
        let parsed = pw_identity::parse_cert_der(&der)?;
        let view = document.identity.trust.live_view(&parsed.cluster, now)?;
        if trust_pin(view.as_signed())? != document.tls_ca_pin {
            return Err(Error::access_denied("bootstrap TLS trust pin mismatch"));
        }
        let cert = verify_certificate_der(&der, view.public_keys())?;
        validate_identity(&document.identity, &cert, &parsed.cluster, now)?;
        if cert.not_after != document.expires_at {
            return Err(Error::access_denied("bootstrap expiry is not certificate-bound"));
        }
        Ok(document)
    }
}

fn trust_pin(view: &pw_ca::SignedTrustView) -> Result<String> {
    let bytes = serde_json::to_vec(view)
        .map_err(|e| Error::internal(format!("encode trust view: {e}")))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn validate_identity(identity: &InjectedIdentity, cert: &CertIdentity, cluster: &str, now: SystemTime) -> Result<()> {
    pw_tls::validate_client_identity(&identity.cert_pem, &identity.key_pem)?;
    if cert.cluster != cluster || cert.is_expired(now) || cert.renewable || cert.bot_name.is_some() || cert.bot_instance.is_some() || cert.generation.is_some() || cert.host_binding.is_some() || cert.route_to_database.is_some() || cert.route_to_cluster.is_some() {
        return Err(Error::access_denied("certificate is not a non-renewable local pathway identity"));
    }
    let expected = RouteToApp { name: format!("pathway/{}", identity.pathway_id), session_id: identity.pathway_id.clone(), target_port: 0, cluster: cluster.to_owned() };
    if cert.route_to_app.as_ref() != Some(&expected) {
        return Err(Error::access_denied("certificate route does not match pathway"));
    }
    if [&identity.pathway_id, &identity.generation, &identity.operation_id].iter().any(|value| value.is_empty() || value.len() > 512 || value.chars().any(|c| c.is_whitespace() || c.is_control())) {
        return Err(Error::bad_parameter("bootstrap metadata is empty"));
    }
    validate_address(&identity.proxy_addr, &identity.proxy_sni)
}

fn validate_address(addr: &str, sni: &str) -> Result<()> {
    let authority: http::uri::Authority = addr.parse().map_err(|_| Error::bad_parameter("invalid proxy address"))?;
    if authority.port_u16().is_none_or(|port| port == 0) || addr.contains('@') || authority.host().is_empty() || sni.is_empty() || sni.len() > 253 || rustls::pki_types::ServerName::try_from(sni.to_owned()).is_err() {
        return Err(Error::bad_parameter("invalid proxy address or SNI"));
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::TestResult;
    use std::{sync::Arc, time::Duration};

    async fn delegated_identity() -> TestResult<InjectedIdentity> {
        let backend = pw_backend::MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let authority = CertAuthority::load_or_init("bootstrap-test",
            Encryptor::from_master(b"bootstrap-test")?, backend, audit).await?;
        let pair = authority.issue_tls(TlsCertReq {
            operation_id: "provision-1".into(), actor: "alice".into(), username: "alice".into(),
            roles: vec!["viewer".into()], traits: Default::default(), cluster: "bootstrap-test".into(),
            ttl: Duration::from_secs(300), expires: None, renewable: false, bot_name: None,
            pinned_ip: None, route_to_app: Some(RouteToApp {
                name: "pathway/guest-1".into(), session_id: "guest-1".into(),
                target_port: 0, cluster: "bootstrap-test".into(),
            }), route_to_database: None, route_to_cluster: None, bot_instance: None,
            generation: None, host_binding: None, mfa_verified: false, checks: Vec::new(),
        }).await?;
        let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
            &authority, &pair.cert_pem, "bootstrap-enrollment").await?;
        Ok(InjectedIdentity { cert_pem: pair.cert_pem, key_pem: pair.key_pem, trust,
            proxy_addr: "192.168.254.1:443".into(), proxy_sni: "bootstrap-test".into(),
            pathway_id: "guest-1".into(), operation_id: "provision-1".into(),
            generation: "generation-1".into() })
    }

    #[tokio::test]
    async fn mmds_reserialization_preserves_independent_bootstrap_pin() -> TestResult {
        let document = GuestBootstrap::from_identity(delegated_identity().await?)?;
        let bytes = document.serialize()?;
        let digest = GuestBootstrap::digest(&bytes)?;
        let mmds = serde_json::json!({ "pathways": document });
        let wire = serde_json::to_vec_pretty(&mmds["pathways"])?;
        let canonical = serde_json::to_vec(&serde_json::from_slice::<serde_json::Value>(&wire)?)?;
        let loaded = GuestBootstrap::validate(&canonical, &digest, "guest-1", "generation-1")?;
        assert_eq!(loaded, document);
        assert!(GuestBootstrap::validate(&canonical, &digest, "guest-1", "generation-2").is_err());
        assert!(GuestBootstrap::validate(&canonical, &"0".repeat(64), "guest-1", "generation-1").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn certificate_key_audience_expiry_and_trust_pin_are_bound() -> TestResult {
        let identity = delegated_identity().await?;
        let mut wrong_key = identity.clone();
        wrong_key.key_pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?.serialize_pem();
        assert!(GuestBootstrap::from_identity(wrong_key).is_err());
        let mut wrong_audience = identity.clone();
        wrong_audience.pathway_id = "guest-2".into();
        assert!(GuestBootstrap::from_identity(wrong_audience).is_err());
        let document = GuestBootstrap::from_identity(identity)?;
        let mut extended = document.clone();
        extended.expires_at += Duration::from_secs(1);
        let mut unpinned = document;
        unpinned.tls_ca_pin = "0".repeat(64);
        for altered in [extended, unpinned] {
            let bytes = altered.serialize()?;
            let digest = GuestBootstrap::digest(&bytes)?;
            assert!(GuestBootstrap::validate(&bytes, &digest, "guest-1", "generation-1").is_err());
        }
        Ok(())
    }
}
