//! Derive the caller's identity from a verified client certificate (Requirement 12.1).
//!
//! Kubernetes access identity comes from the certificate, never from a request header: the presented
//! certificate is checked against the cluster CA(s) (signature + validity window) and the identity is
//! decoded from its subject/extension OIDs. This mirrors the application relay's `AppCertVerifier`,
//! but yields a full [`Identity`] (username + roles + traits) rather than an app route, since the kube
//! service authorizes and impersonates against the caller's own identity.

use pw_errs::{Error, Result};
use pw_identity::Identity;

/// Verifies a client certificate against the cluster CA(s) and extracts the authenticated identity.
pub struct KubeCertVerifier {
    /// Cluster CA certificates in DER form.
    ca_der: Vec<Vec<u8>>,
}

impl KubeCertVerifier {
    /// Build from cluster CA certificates in PEM form (the CA-bootstrap output).
    pub fn from_pem(ca_pems: &[String]) -> Result<Self> {
        let mut ca_der = Vec::with_capacity(ca_pems.len());
        for pem in ca_pems {
            ca_der.push(pem_to_der(pem)?);
        }
        Ok(KubeCertVerifier { ca_der })
    }

    /// Verify `cert_der` — its signature must chain to a trusted cluster CA and it must be within its
    /// validity window — and return the [`Identity`] encoded in it. Identity is derived from the
    /// certificate only, never a header (Requirement 12.1).
    pub fn verify(&self, cert_der: &[u8]) -> Result<Identity> {
        use x509_parser::prelude::*;

        let (_, leaf) = X509Certificate::from_der(cert_der)
            .map_err(|e| Error::bad_parameter(format!("kube client cert parse: {e}")))?;

        let mut signed_by_ca = false;
        for ca in &self.ca_der {
            let (_, ca_cert) = X509Certificate::from_der(ca)
                .map_err(|error| Error::internal(format!("configured kube CA parse: {error}")))?;
            if leaf.verify_signature(Some(ca_cert.public_key())).is_ok() {
                signed_by_ca = true;
                break;
            }
        }
        if !signed_by_ca {
            return Err(Error::access_denied(
                "kube client cert not signed by cluster CA",
            ));
        }
        if !leaf.validity().is_valid() {
            return Err(Error::access_denied("kube client cert expired"));
        }

        Ok(pw_identity::parse_cert_der(cert_der)?.identity)
    }
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| Error::bad_parameter("ca pem: no certificate"))?
        .map_err(|e| Error::bad_parameter(format!("ca pem: {e}")))?;
    Ok(cert.as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::{required, TestResult};
    use std::time::Duration;

    async fn ca_and_client_cert() -> TestResult<(String, Vec<u8>)> {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let pair = ca
            .issue_tls(TlsCertReq {
                username: "alice".into(),
                roles: vec!["kube-dev".into(), "viewer".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
            })
            .await?;
        let der = pw_ca::pem_to_der(&pair.cert_pem)?;
        let ca_pem = required(
            ca.ca_certs(CaType::Tls).await?.into_iter().next(),
            "kube test CA certificate",
        )?;
        Ok((ca_pem, der))
    }

    #[tokio::test]
    async fn verifies_ca_signed_cert_and_extracts_identity() -> TestResult {
        // Requirement 12.1: identity (username + roles) comes from the verified certificate.
        let (ca_pem, der) = ca_and_client_cert().await?;
        let verifier = KubeCertVerifier::from_pem(&[ca_pem])?;
        let id = verifier.verify(&der)?;
        assert_eq!(id.username, "alice");
        assert!(id.roles.contains(&"kube-dev".to_string()));
        assert!(id.roles.contains(&"viewer".to_string()));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_cert_from_another_ca() -> TestResult {
        let (_ca_pem, der) = ca_and_client_cert().await?;
        let other = CertAuthority::new("other", Encryptor::from_master(b"x")?)?;
        let other_ca_pem = required(
            other.ca_certs(CaType::Tls).await?.into_iter().next(),
            "other kube CA certificate",
        )?;
        let verifier = KubeCertVerifier::from_pem(&[other_ca_pem])?;
        assert!(matches!(verifier.verify(&der), Err(Error::AccessDenied(_))));
        Ok(())
    }
}
