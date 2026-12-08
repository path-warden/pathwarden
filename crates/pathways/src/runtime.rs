//! Immutable runtime ownership shared by host transport and runtime adapters.
use crate::PathwaySpec;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// The only intrinsic control-plane endpoint on the isolated guest link.
/// It is resolved by source authority, never by a guest-supplied external address.
pub const GUEST_GATEWAY_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 168, 254, 1);
pub const GUEST_GATEWAY_V6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfd00, 0x5747, 0x4553, 0x5400, 0, 0, 0, 1);
pub const GUEST_CONTROL_PORT: u16 = 443;

pub fn is_guest_control(address: std::net::SocketAddr) -> bool {
    address.port() == GUEST_CONTROL_PORT
        && (address.ip() == GUEST_GATEWAY_V4 || address.ip() == GUEST_GATEWAY_V6)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIdentity {
    pub pathway_id: String,
    pub owner: String,
    pub generation: String,
}

impl RuntimeIdentity {
    pub fn validate(&self) -> Result<()> {
        for value in [&self.pathway_id, &self.owner, &self.generation] {
            if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
                return Err(Error::access_denied("invalid runtime operation identity"));
            }
        }
        Ok(())
    }

    /// Opaque pool ownership key; length framing prevents tuple ambiguity.
    pub fn registration_scope(&self, operation_id: &str) -> Result<String> {
        use sha2::{Digest, Sha256};
        self.validate()?;
        if operation_id.is_empty() || operation_id.len() > 512 || operation_id.chars().any(char::is_control) {
            return Err(Error::access_denied("invalid runtime registration operation"));
        }
        let mut digest = Sha256::new();
        digest.update(b"pathway-runtime-registration-v1");
        for value in [&*self.pathway_id, &*self.owner, &*self.generation, operation_id] {
            digest.update((value.len() as u64).to_be_bytes());
            digest.update(value.as_bytes());
        }
        Ok(format!("{:x}", digest.finalize()))
    }

    /// Decode ownership inside an authenticated, audit-bound provision request.
    /// This is not certificate authentication; the bootstrap consumer verifies its chain.
    pub fn from_spec(spec: &PathwaySpec) -> Result<Self> {
        let injected = spec.identity.as_ref()
            .ok_or_else(|| Error::access_denied("runtime lacks delegated identity"))?;
        let certificate = rustls_pemfile::certs(&mut injected.cert_pem.as_bytes())
            .next().transpose()
            .map_err(|_| Error::access_denied("invalid runtime certificate"))?
            .ok_or_else(|| Error::access_denied("missing runtime certificate"))?;
        let certificate = pw_identity::parse_cert_der(certificate.as_ref())?;
        if certificate.is_expired(SystemTime::now()) {
            return Err(Error::unauthenticated("runtime identity expired"));
        }
        let value = Self {
            pathway_id: injected.pathway_id.clone(),
            owner: certificate.identity.username,
            generation: injected.generation.clone(),
        };
        value.validate()?;
        Ok(value)
    }
}
