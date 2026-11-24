//! Operator-mounted, per-session PostgreSQL client certificate issuer.
//!
//! The CA certificate and private key are runtime secrets supplied directly by the process that
//! mounts them. They are never part of a [`DatabaseResource`](crate::DatabaseResource), a control
//! envelope, audit record, or generated configuration.

use crate::{UpstreamCredentialProvider, UpstreamCredentialRequest, UpstreamCredentialV1};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

/// Mints one PostgreSQL mTLS client certificate per admitted database session from an
/// operator-mounted client CA. CA material is held only in zeroizing process memory.
pub struct OperatorMountedClientCaProvider {
    ca_certificate_pem: Zeroizing<String>,
    ca_private_key_pem: Zeroizing<String>,
}

impl std::fmt::Debug for OperatorMountedClientCaProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorMountedClientCaProvider")
            .field("ca_certificate_pem", &"<redacted>")
            .field("ca_private_key_pem", &"<redacted>")
            .finish()
    }
}

impl OperatorMountedClientCaProvider {
    /// Construct from mounted CA PEM material. This validates both inputs immediately while never
    /// exposing their parser errors, which can include portions of untrusted input.
    pub fn from_mounted_pem(
        ca_certificate_pem: String,
        ca_private_key_pem: String,
    ) -> Result<Self> {
        let ca_params = CertificateParams::from_ca_cert_pem(&ca_certificate_pem)
            .map_err(|_| Error::bad_parameter("invalid mounted database client CA certificate"))?;
        let ca_key = KeyPair::from_pem(&ca_private_key_pem)
            .map_err(|_| Error::bad_parameter("invalid mounted database client CA private key"))?;
        ca_params
            .self_signed(&ca_key)
            .map_err(|_| Error::bad_parameter("mounted database client CA cannot sign"))?;
        Ok(Self {
            ca_certificate_pem: Zeroizing::new(ca_certificate_pem),
            ca_private_key_pem: Zeroizing::new(ca_private_key_pem),
        })
    }

    fn issue_client_certificate(
        &self,
        request: UpstreamCredentialRequest,
    ) -> Result<UpstreamCredentialV1> {
        request.validate()?;
        let now = OffsetDateTime::now_utc();
        let expires_at = OffsetDateTime::from(request.expires_at);
        if expires_at <= now {
            return Err(Error::bad_parameter(
                "database credential expiry must be in the future",
            ));
        }
        let ca_params = CertificateParams::from_ca_cert_pem(&self.ca_certificate_pem)
            .map_err(|_| Error::internal("mounted database client CA became unreadable"))?;
        let ca_key = KeyPair::from_pem(&self.ca_private_key_pem)
            .map_err(|_| Error::internal("mounted database client CA key became unreadable"))?;
        let issuer = ca_params
            .self_signed(&ca_key)
            .map_err(|_| Error::internal("mounted database client CA cannot sign"))?;
        let mut leaf_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|_| Error::internal("database client certificate parameters"))?;
        let mut subject = DistinguishedName::new();
        subject.push(DnType::CommonName, request.upstream_username.clone());
        leaf_params.distinguished_name = subject;
        leaf_params.not_before = now - Duration::minutes(1);
        leaf_params.not_after = expires_at;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key =
            KeyPair::generate().map_err(|_| Error::internal("database client key generation"))?;
        let leaf = leaf_params
            .signed_by(&leaf_key, &issuer, &ca_key)
            .map_err(|_| Error::internal("database client certificate signing"))?;
        UpstreamCredentialV1::new(
            request.upstream_username,
            leaf.pem().into_bytes(),
            leaf_key.serialize_pem().into_bytes(),
            request.expires_at,
        )
    }
}

#[async_trait]
impl UpstreamCredentialProvider for OperatorMountedClientCaProvider {
    async fn issue(&self, request: UpstreamCredentialRequest) -> Result<UpstreamCredentialV1> {
        self.issue_client_certificate(request)
    }
}
