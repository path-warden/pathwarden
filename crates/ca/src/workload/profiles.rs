use super::{ActiveSigner, Purpose};
use crate::verified_csr_key;
use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING};
use base64::Engine;
use pw_errs::{Error, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use serde_json::Value;
use std::time::SystemTime;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn kid(public: &[u8]) -> String {
    b64(ring::digest::digest(&ring::digest::SHA256, public).as_ref())
}

/// Generate an independently keyed workload authority and its public SPIFFE JWK.
pub(super) fn generate(
    domain: &str,
    purpose: Purpose,
    not_after: SystemTime,
) -> Result<(Vec<u8>, Value)> {
    if domain.is_empty() || domain.contains('/') || domain.chars().any(char::is_whitespace) {
        return Err(Error::bad_parameter("invalid workload trust domain"));
    }
    match purpose {
        Purpose::X509 => {
            let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
                .map_err(|e| Error::internal(format!("workload X.509 keygen: {e}")))?;
            let mut params = CertificateParams::new(Vec::new())
                .map_err(|e| Error::internal(format!("workload CA params: {e}")))?;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.not_before = crate::offset_dt(SystemTime::now())?;
            params.not_after = crate::offset_dt(not_after)?;
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, format!("spiffe://{domain}"));
            params.distinguished_name = dn;
            let cert = params
                .self_signed(&key)
                .map_err(|e| Error::internal(format!("workload CA certificate: {e}")))?;
            let raw = key.public_key_raw();
            let jwk = serde_json::json!({"kty":"AKP","alg":"ML-DSA-87","use":"x509-svid",
                "pub":b64(raw),"x5c":[base64::engine::general_purpose::STANDARD.encode(cert.der())]});
            Ok((key.serialize_der(), jwk))
        }
        Purpose::Jwt => {
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .map_err(|e| Error::internal(format!("workload JWT keygen: {e}")))?;
            let raw = key.public_key_raw();
            if raw.len() != 65 || raw[0] != 4 {
                return Err(Error::internal("invalid P-256 public key"));
            }
            let jwk = serde_json::json!({"kty":"EC","crv":"P-256","alg":"ES256","use":"jwt-svid",
                "kid":kid(raw),"x":b64(&raw[1..33]),"y":b64(&raw[33..])});
            Ok((key.serialize_der(), jwk))
        }
    }
}

fn local_id<'a>(id: &'a str, domain: &str) -> Result<&'a str> {
    let path = id
        .strip_prefix("spiffe://")
        .and_then(|s| s.strip_prefix(domain))
        .and_then(|s| s.strip_prefix('/'))
        .ok_or_else(|| Error::bad_parameter("not a local SPIFFE ID"))?;
    if path.len() > 255
        || path.split('/').any(|s| {
            s.is_empty()
                || matches!(s, "." | "..")
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
    {
        return Err(Error::bad_parameter("noncanonical workload identity path"));
    }
    Ok(id)
}

impl ActiveSigner {
    fn check_expiry(&self, expires: SystemTime) -> Result<u64> {
        let exp = expires
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::bad_parameter("invalid workload expiry"))?
            .as_secs();
        if expires > self.not_after
            || SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(exp) <= SystemTime::now()
        {
            return Err(Error::access_denied(
                "workload expiry outside signer validity",
            ));
        }
        Ok(exp)
    }
    pub fn sign_jwt(&self, id: &str, audiences: &[String], expires: SystemTime) -> Result<String> {
        if self.purpose != Purpose::Jwt
            || audiences.is_empty()
            || audiences.iter().any(String::is_empty)
        {
            return Err(Error::bad_parameter("invalid JWT workload profile"));
        }
        let sub = local_id(id, &self.domain)?;
        let exp = self.check_expiry(expires)?;
        let kid = self.jwk["kid"]
            .as_str()
            .ok_or_else(|| Error::unavailable("missing workload JWT key ID"))?;
        let header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::ES256,
            kid: Some(kid.to_owned()),
            ..Default::default()
        };
        let claims = serde_json::json!({"sub":sub,"aud":audiences,"exp":exp});
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ec_der(&self.pkcs8),
        )
        .map_err(|_| Error::internal("workload JWT signing failed"))
    }

    pub fn sign_x509(&self, id: &str, csr: &str, expires: SystemTime) -> Result<String> {
        if self.purpose != Purpose::X509 {
            return Err(Error::bad_parameter("invalid X.509 workload profile"));
        }
        let uri = local_id(id, &self.domain)?;
        self.check_expiry(expires)?;
        let public_key = verified_csr_key(csr)?;
        if !matches!(public_key, crate::VerifiedPublicKey::Mldsa(_)) {
            return Err(Error::bad_parameter("workload CSR must use ML-DSA-87"));
        }
        let issuer_key = crate::MldsaSigningKey {
            inner: PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &self.pkcs8)
                .map_err(|_| Error::internal("invalid ML-DSA issuer key"))?,
        };
        let x5c = self
            .jwk
            .get("x5c")
            .and_then(Value::as_array)
            .and_then(|v| v.first())
            .and_then(Value::as_str)
            .ok_or_else(|| Error::internal("workload issuer has no certificate"))?;
        let cert_bytes = base64::engine::general_purpose::STANDARD
            .decode(x5c)
            .map_err(|_| Error::internal("invalid workload issuer certificate"))?;
        let issuer = rcgen::Issuer::from_ca_cert_der(&cert_bytes.into(), issuer_key)
            .map_err(|e| Error::internal(format!("parse workload issuer certificate: {e}")))?;
        let mut params = CertificateParams::new(Vec::new())
            .map_err(|e| Error::internal(format!("leaf params: {e}")))?;
        params.distinguished_name = DistinguishedName::new();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        params.is_ca = IsCa::ExplicitNoCa;
        params.not_before = crate::offset_dt(SystemTime::now())?;
        params.not_after = crate::offset_dt(expires)?;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(
            uuid::Uuid::new_v4().as_bytes(),
        ));
        // rcgen marks SAN critical for an empty DN and encodes even long URI names.
        params.subject_alt_names = vec![rcgen::SanType::URI(
            uri.try_into()
                .map_err(|_| Error::bad_parameter("invalid workload URI"))?,
        )];
        params
            .signed_by(&public_key, &issuer)
            .map(|cert| cert.pem())
            .map_err(|e| Error::internal(format!("sign workload X.509 credential: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn jwt_signer() -> std::result::Result<ActiveSigner, Box<dyn std::error::Error>> {
        let expiry = SystemTime::now()
            .checked_add(std::time::Duration::from_secs(300))
            .ok_or("expiry overflow")?;
        let (pkcs8, jwk) = generate("example.test", Purpose::Jwt, expiry)?;
        Ok(ActiveSigner {
            domain: "example.test".to_owned(),
            purpose: Purpose::Jwt,
            pkcs8,
            jwk,
            not_after: expiry,
            backend_revision: "test".to_owned(),
            checks: Vec::new(),
            enc: Arc::new(crate::Encryptor::from_master(&[7u8; 32])?),
        })
    }

    #[test]
    fn generates_independent_profiles_and_public_jwks(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let expiry = SystemTime::now()
            .checked_add(std::time::Duration::from_secs(300))
            .ok_or("expiry overflow")?;
        let (xkey, xjwk) = generate("example.test", Purpose::X509, expiry)?;
        let (jkey, jjwk) = generate("example.test", Purpose::Jwt, expiry)?;
        assert!(xkey != jkey);
        assert_eq!(xjwk["use"], "x509-svid");
        assert_eq!(jjwk["use"], "jwt-svid");
        assert!(xjwk["x5c"].as_array().is_some());
        assert!(jjwk.get("x5c").is_none());
        assert!(jjwk["kid"].as_str().is_some_and(|id| !id.is_empty()));
        Ok(())
    }

    #[test]
    fn jwt_signature_and_canonical_id_are_verified(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let signer = jwt_signer()?;
        let expiry = SystemTime::now()
            .checked_add(std::time::Duration::from_secs(60))
            .ok_or("expiry overflow")?;
        let token = signer.sign_jwt(
            "spiffe://example.test/payments/api",
            &["svc".to_owned()],
            expiry,
        )?;
        let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(signer.jwk.clone())?;
        let key = jsonwebtoken::DecodingKey::from_jwk(&jwk)?;
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&["svc"]);
        let claims: serde_json::Value = jsonwebtoken::decode(&token, &key, &validation)?.claims;
        assert_eq!(claims["sub"], "spiffe://example.test/payments/api");
        assert!(signer
            .sign_jwt("payments/api", &["svc".to_owned()], expiry)
            .is_err());
        assert!(signer
            .sign_jwt(
                "spiffe://other.test/payments/api",
                &["svc".to_owned()],
                expiry
            )
            .is_err());
        assert!(signer
            .sign_jwt("spiffe://example.test/", &["svc".to_owned()], expiry)
            .is_err());
        assert!(signer
            .sign_jwt(
                "spiffe://example.test/payments/../api",
                &["svc".to_owned()],
                expiry
            )
            .is_err());
        assert!(signer
            .sign_jwt("spiffe://example.test/payments/api", &[], expiry)
            .is_err());
        let header = jsonwebtoken::decode_header(&token)?;
        assert_eq!(header.kid.as_deref(), signer.jwk["kid"].as_str());
        Ok(())
    }

    #[test]
    fn x509_leaf_uses_only_proved_key_and_authorized_uri(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        use x509_parser::{extensions::GeneralName, prelude::FromDer};
        let mut signer = jwt_signer()?;
        (signer.pkcs8, signer.jwk) = generate(&signer.domain, Purpose::X509, signer.not_after)?;
        signer.purpose = Purpose::X509;
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
        let mut injected = CertificateParams::new(vec!["untrusted.invalid".to_owned()])?;
        injected.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let csr = injected.serialize_request(&key)?.pem()?;
        let expires = SystemTime::now() + std::time::Duration::from_secs(45);
        for len in [127, 128, 255] {
            let id = format!("spiffe://example.test/{}", "a".repeat(len));
            let der = crate::pem_to_der(&signer.sign_x509(&id, &csr, expires)?)?;
            let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(&der)?;
            assert_eq!(
                leaf.public_key().subject_public_key.data.as_ref(),
                key.public_key_raw()
            );
            assert!(leaf.subject().iter().next().is_none());
            let san = leaf.subject_alternative_name()?.ok_or("missing SAN")?;
            assert!(san.critical);
            assert_eq!(san.value.general_names, [GeneralName::URI(&id)]);
            assert!(
                !leaf
                    .basic_constraints()?
                    .ok_or("missing basicConstraints")?
                    .value
                    .ca
            );
            let ku = leaf.key_usage()?.ok_or("missing KU")?;
            assert!(ku.critical && ku.value.digital_signature() && !ku.value.key_cert_sign());
            let eku = leaf.extended_key_usage()?.ok_or("missing EKU")?;
            assert!(eku.value.server_auth && eku.value.client_auth);
            assert_eq!(
                leaf.validity().not_after.timestamp(),
                crate::offset_dt(expires)?.unix_timestamp()
            );
        }
        let id = "spiffe://example.test/api";
        let classical = injected.serialize_request(&KeyPair::generate()?)?.pem()?;
        assert!(signer.sign_x509(id, &classical, expires).is_err());
        assert!(signer
            .sign_x509(
                id,
                &csr,
                signer.not_after + std::time::Duration::from_secs(1)
            )
            .is_err());
        assert!(signer.sign_x509(id, &csr, SystemTime::now()).is_err());
        assert!(signer.sign_jwt(id, &["svc".to_owned()], expires).is_err());
        let (_, mut bad) = x509_parser::pem::parse_x509_pem(csr.as_bytes())?;
        *bad.contents.last_mut().ok_or("empty CSR")? ^= 1;
        let forged = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            base64::engine::general_purpose::STANDARD.encode(bad.contents)
        );
        assert!(signer.sign_x509(id, &forged, expires).is_err());
        Ok(())
    }
}
