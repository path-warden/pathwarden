//! Narrow phase recovery over an independently enrolled CA and mandatory peer mTLS.

use crate::{Client, Response};
use pw_ca::{CaType, SignedTrustView, TrustView};
use pw_errs::{Error, Result};
use std::time::SystemTime;

/// This client cannot send user requests or replace its independently enrolled recovery pin.
pub struct RecoveryClient {
    client: Client,
    recovery_ca_pem: String,
    cluster: String,
}

impl RecoveryClient {
    pub fn new(
        proxy_addr: &str,
        recovery_ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
        cluster: &str,
    ) -> Result<Self> {
        if cluster.is_empty() {
            return Err(Error::bad_parameter(
                "CA recovery requires an enrolled cluster scope",
            ));
        }
        let client = Client::with_identity_protocol(
            proxy_addr,
            cert_pem,
            key_pem,
            recovery_ca_pem.as_bytes(),
            pw_mux::ALPN_CA_RECOVERY,
            None,
        )?;
        let snapshot = client.config.load_full();
        let source = snapshot
            .source
            .as_ref()
            .ok_or_else(|| Error::bad_parameter("CA recovery requires a client certificate"))?;
        let identity = pw_identity::parse_cert_der(source.certificate.as_ref())?;
        if !matches!(identity.identity.roles.as_slice(), [role] if role == "ca-recovery") {
            return Err(Error::access_denied(
                "CA recovery requires a recovery-only identity",
            ));
        }
        let now = SystemTime::now();
        if identity.not_after <= now {
            return Err(Error::unauthenticated(
                "CA recovery source identity expired",
            ));
        }
        Ok(Self {
            client,
            recovery_ca_pem: recovery_ca_pem.to_owned(),
            cluster: cluster.to_owned(),
        })
    }

    /// Keep recovery on the operator's TLS name when its TCP address differs.
    pub fn with_server_name(mut self, name: impl Into<String>) -> Result<Self> {
        self.client = self.client.with_server_name(name)?;
        Ok(self)
    }

    /// Fetch a bounded phase; authentication never depends on a rotating live root.
    pub async fn trust_view(&self, class: CaType) -> Result<TrustView> {
        let path = match class {
            CaType::Tls => "/auth/v1/ca/trust?type=tls",
            CaType::Ssh => "/auth/v1/ca/trust?type=ssh",
            CaType::Jwt => "/auth/v1/ca/trust?type=jwt",
        };
        let body = self
            .request(http::Method::GET, path, &[])
            .await?
            .into_result()?;
        let signed: SignedTrustView = serde_json::from_slice(&body)
            .map_err(|error| Error::bad_parameter(format!("CA recovery view: {error}")))?;
        signed.verify(
            &self.recovery_ca_pem,
            &self.cluster,
            class,
            self.client.observe_clock()?,
        )
    }

    /// The server derives the consumer identity from mTLS, not from this payload.
    pub async fn acknowledge(&self, view: &TrustView) -> Result<()> {
        view.check(SystemTime::now())?;
        if view.cluster() != self.cluster {
            return Err(Error::access_denied(
                "CA recovery acknowledgement scope mismatch",
            ));
        }
        let body = serde_json::to_vec(view.as_signed())
            .map_err(|error| Error::internal(format!("CA acknowledgement encode: {error}")))?;
        self.request(http::Method::POST, "/auth/v1/ca/trust/ack", &body)
            .await?
            .into_result()?;
        Ok(())
    }

    /// Publish this enrolled peer's current TLS phase; the root never treats it as user trust.
    pub async fn publish(&self, view: &TrustView) -> Result<()> {
        view.check(SystemTime::now())?;
        if view.ca_type() != CaType::Tls {
            return Err(Error::bad_parameter(
                "peer recovery publishes TLS transport trust only",
            ));
        }
        let body = serde_json::to_vec(view.as_signed())
            .map_err(|error| Error::internal(format!("peer trust encode: {error}")))?;
        self.request(http::Method::POST, "/auth/v1/ca/trust/peer", &body)
            .await?
            .into_result()?;
        Ok(())
    }

    async fn request(&self, method: http::Method, path: &str, body: &[u8]) -> Result<Response> {
        self.client
            .do_with_headers(method, path, body, &[("content-type", "application/json")])
            .await
    }
}
