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

        let signed_by_ca = self.ca_der.iter().any(|ca| {
            X509Certificate::from_der(ca)
                .ok()
                .map(|(_, ca_cert)| leaf.verify_signature(Some(ca_cert.public_key())).is_ok())
                .unwrap_or(false)
        });
        if !signed_by_ca {
            return Err(Error::access_denied("kube client cert not signed by cluster CA"));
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use std::time::Duration;

    async fn ca_and_client_cert() -> (String, Vec<u8>) {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k").unwrap()).unwrap();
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
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
            mfa_verified: false,
            })
            .await
            .unwrap();
        let der = pw_ca::pem_to_der(&pair.cert_pem).unwrap();
        let ca_pem = ca.ca_certs(CaType::Tls).await.unwrap()[0].clone();
        (ca_pem, der)
    }

    #[tokio::test]
    async fn verifies_ca_signed_cert_and_extracts_identity() {
        // Requirement 12.1: identity (username + roles) comes from the verified certificate.
        let (ca_pem, der) = ca_and_client_cert().await;
        let verifier = KubeCertVerifier::from_pem(&[ca_pem]).unwrap();
        let id = verifier.verify(&der).unwrap();
        assert_eq!(id.username, "alice");
        assert!(id.roles.contains(&"kube-dev".to_string()));
        assert!(id.roles.contains(&"viewer".to_string()));
    }

    #[tokio::test]
    async fn rejects_cert_from_another_ca() {
        let (_ca_pem, der) = ca_and_client_cert().await;
        let other = CertAuthority::new("other", Encryptor::from_master(b"x").unwrap()).unwrap();
        let other_ca_pem = other.ca_certs(CaType::Tls).await.unwrap()[0].clone();
        let verifier = KubeCertVerifier::from_pem(&[other_ca_pem]).unwrap();
        assert!(matches!(verifier.verify(&der), Err(Error::AccessDenied(_))));
    }
}
