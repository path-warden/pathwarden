//! Finite live trust and independently enrolled recovery credentials travel as one snapshot.

use crate::RecoveryClient;
use pw_ca::{CaType, Issuer, RecoveryTlsReq, SignedTrustView, TrustView};
use pw_errs::{Error, Result};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

#[derive(Default)]
enum ViewCache {
    #[default]
    Unchecked,
    Verified(TrustView),
    Rejected,
}

/// Contains private recovery key material; intentionally does not implement Debug.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustEnrollment {
    view: SignedTrustView,
    recovery_ca_pem: String,
    recovery_cert_pem: String,
    recovery_key_pem: String,
    #[serde(skip)]
    cache: Arc<Mutex<ViewCache>>,
}

impl PartialEq for TrustEnrollment {
    fn eq(&self, other: &Self) -> bool {
        self.view == other.view
            && self.recovery_ca_pem == other.recovery_ca_pem
            && self.recovery_cert_pem == other.recovery_cert_pem
            && self.recovery_key_pem == other.recovery_key_pem
    }
}

impl Eq for TrustEnrollment {}

impl TrustEnrollment {
    pub fn new(
        view: TrustView,
        recovery_ca_pem: String,
        recovery_cert_pem: String,
        recovery_key_pem: String,
    ) -> Result<Self> {
        view.check(SystemTime::now())?;
        let cluster = view.cluster().to_owned();
        let enrollment = Self {
            view: view.into_signed(),
            recovery_ca_pem,
            recovery_cert_pem,
            recovery_key_pem,
            cache: Arc::default(),
        };
        enrollment.live_view(&cluster, SystemTime::now())?;
        Ok(enrollment)
    }

    /// Enroll phase recovery for a verified, still-live local TLS credential.
    /// The recovery credential grants only phase access, never normal user authority.
    pub async fn issue_for_certificate(
        ca: &dyn Issuer,
        cert_pem: &str,
        operation_id: &str,
    ) -> Result<Self> {
        let view = ca.trust_view(CaType::Tls).await?;
        let der = pw_ca::pem_to_der(cert_pem)?;
        let certificate = pw_identity::verify_certificate_der(&der, view.public_keys())?;
        if certificate.cluster != view.cluster() {
            return Err(Error::access_denied(
                "enrollment certificate belongs to another cluster",
            ));
        }
        let started = SystemTime::now();
        let expires = certificate.not_after;
        let remaining = expires
            .duration_since(started)
            .map_err(|_| Error::unauthenticated("enrollment source expired"))?;
        tokio::time::timeout(remaining, async {
            let recovery = ca
                .issue_recovery_tls(RecoveryTlsReq {
                    operation_id: operation_id.to_owned(),
                    actor: certificate.identity.username.clone(),
                    name: certificate.identity.username.clone(),
                    dns_names: Vec::new(),
                    ttl: Duration::from_secs(365 * 24 * 3600),
                    checks: certificate.subject_authority.clone(),
                })
                .await?;
            let anchor = ca.recovery_anchor().await?;
            let now = SystemTime::now();
            if now < started || now >= expires {
                return Err(Error::unauthenticated(
                    "enrollment source expired or clock moved backward",
                ));
            }
            Self::new(view, anchor, recovery.cert_pem, recovery.key_pem)
        })
        .await
        .map_err(|_| Error::unauthenticated("enrollment source expired during issuance"))?
    }

    pub fn recovery_anchor(&self) -> &str {
        &self.recovery_ca_pem
    }

    /// Ordering metadata only; callers still need live_view before using any keys.
    pub fn view_version(&self) -> (u64, SystemTime) {
        (self.view.generation, self.view.issued_at)
    }

    pub fn live_view(&self, cluster: &str, now: SystemTime) -> Result<TrustView> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::unavailable("trust enrollment cache unavailable"))?;
        if matches!(*cache, ViewCache::Unchecked) {
            match self
                .view
                .clone()
                .verify(&self.recovery_ca_pem, cluster, CaType::Tls, now)
            {
                Ok(view) => *cache = ViewCache::Verified(view),
                Err(error) => {
                    *cache = ViewCache::Rejected;
                    return Err(error);
                }
            }
        }
        match &*cache {
            ViewCache::Verified(view) if view.cluster() == cluster => {
                view.check(now)?;
                Ok(view.clone())
            }
            _ => Err(Error::access_denied(
                "trust enrollment is not valid for this cluster",
            )),
        }
    }

    /// Only an independently authenticated fresh view can replace an expired snapshot.
    pub fn install_view(&mut self, view: TrustView) -> Result<()> {
        view.check(SystemTime::now())?;
        self.view.check_replacement(view.as_signed())?;
        let verified = view.into_signed().verify(
            &self.recovery_ca_pem,
            &self.view.cluster,
            CaType::Tls,
            SystemTime::now(),
        )?;
        self.view = verified.as_signed().clone();
        self.cache = Arc::new(Mutex::new(ViewCache::Verified(verified)));
        Ok(())
    }

    pub fn recovery_client(&self, proxy_addr: &str, cluster: &str) -> Result<RecoveryClient> {
        let certificate = pw_ca::pem_to_der(&self.recovery_cert_pem)?;
        let transport = pw_identity::TransportContext::from_verified_der(
            &certificate,
            std::slice::from_ref(&self.recovery_ca_pem),
            None,
        )?;
        let identity = transport
            .auth_context()
            .and_then(|context| context.certificate())
            .ok_or_else(|| {
                Error::unauthenticated("recovery enrollment has no verified identity")
            })?;
        if identity.cluster != cluster {
            return Err(Error::access_denied("recovery enrollment cluster mismatch"));
        }
        RecoveryClient::new(
            proxy_addr,
            &self.recovery_ca_pem,
            &self.recovery_cert_pem,
            &self.recovery_key_pem,
            cluster,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CertAuthority, Encryptor, TlsCertReq};
    use pw_identity::TransportContext;
    use pw_test_support::{required, TestResult};

    async fn authority() -> TestResult<CertAuthority> {
        let backend = pw_backend::MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        Ok(CertAuthority::load_or_init(
            "enrollment",
            Encryptor::from_master(b"enrollment-test")?,
            backend,
            audit,
        )
        .await?)
    }

    #[tokio::test]
    async fn enrollment_requires_live_local_source_and_cannot_authorize_normal_tls() -> TestResult {
        let local = authority().await?;
        let foreign = authority().await?;
        let pair = local
            .issue_tls(TlsCertReq {
                operation_id: "enrollment-source".into(),
                actor: "alice".into(),
                username: "alice".into(),
                checks: Vec::new(),
                roles: vec!["viewer".into()],
                traits: Default::default(),
                cluster: "enrollment".into(),
                ttl: Duration::from_secs(2),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                host_binding: None,
                expires: None,
            })
            .await?;
        assert!(
            TrustEnrollment::issue_for_certificate(&foreign, &pair.cert_pem, "foreign-enrollment",)
                .await
                .is_err(),
            "a matching cluster name is not source provenance"
        );

        let enrolled =
            TrustEnrollment::issue_for_certificate(&local, &pair.cert_pem, "local-enrollment")
                .await?;
        let recovery_der = pw_ca::pem_to_der(&enrolled.recovery_cert_pem)?;
        let context = TransportContext::from_verified_der(
            &recovery_der,
            std::slice::from_ref(&enrolled.recovery_ca_pem),
            None,
        )?;
        assert_eq!(
            required(context.auth_context(), "recovery identity")?
                .identity()
                .roles,
            vec!["ca-recovery"],
        );
        let live = enrolled.live_view("enrollment", SystemTime::now())?;
        assert!(
            TransportContext::from_verified_der(&recovery_der, live.public_keys(), None,).is_err(),
            "recovery credentials must not chain to live TLS roots"
        );

        let source = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&pair.cert_pem)?)?;
        let remaining = source
            .not_after
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(remaining + Duration::from_millis(50)).await;
        assert!(
            TrustEnrollment::issue_for_certificate(&local, &pair.cert_pem, "expired-enrollment",)
                .await
                .is_err(),
            "an expired normal identity cannot enroll fresh recovery authority"
        );
        Ok(())
    }
}
