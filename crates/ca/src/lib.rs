//! Certificate authority: SSH, TLS, and JWT issuance with key sealing and graceful rotation
//! (design.md §3.3; Requirements 3, 6).
//!
//! Three CA classes share one [`Issuer`] interface. Private keys are sealed at rest
//! ([`seal::Encryptor`]); audited phases and authenticated acknowledgements survive restart.
//! Prepared keys cannot sign or authorize authentication. Committed views permit the
//! previous key only until the fixed overlap cutoff, independently of cleanup progress.
//! Live verifiers consume finite [`TrustView`] snapshots and independently enrolled
//! recovery trust. Archived public keys are available only through [`RecordingVerifier`].
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod seal;
pub mod workload;

pub use seal::Encryptor;

use async_trait::async_trait;
use base64::Engine;
use parking_lot::{Mutex, RwLock};
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, Log, ReleaseRef};
use pw_backend::authority::{AuthorityStatus, AuthorityTask, AuthorityWatch};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_identity::{Identity, RouteToApp, RouteToDatabase, Traits};
use serde::{
    de::{self, DeserializeOwned},
    Deserialize, Serialize,
};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};
use std::{borrow::Cow, sync::Arc};

mod clock;
mod rotation;
pub use rotation::RecordingVerifier;
use rotation::{ClassState, RotationMetadata};

/// Backend keys under which the sealed CA material for each class is persisted (Requirement 14).
pub const CA_TLS_KEY: &str = "/ca/tls";
const CA_JWT_KEY: &str = "/ca/jwt";
const CA_SSH_KEY: &str = "/ca/ssh";

/// The three CA classes pathwarden manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum CaType {
    Ssh,
    Tls,
    Jwt,
}

/// Durable lifecycle phase for one CA class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RotationPhase {
    Stable,
    Prepared,
    Committed,
    Retiring,
    Retired,
}

/// Validation for finite CA overlap and trust views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationPolicy {
    pub overlap: Duration,
    pub cleanup: Duration,
    pub trust_view_ttl: Duration,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            overlap: Duration::from_secs(24 * 60 * 60),
            cleanup: Duration::from_secs(30 * 60),
            trust_view_ttl: Duration::from_secs(5 * 60),
        }
    }
}

impl RotationPolicy {
    pub fn new(overlap: Duration, cleanup: Duration, trust_view_ttl: Duration) -> Result<Self> {
        if overlap.is_zero() || cleanup.is_zero() || trust_view_ttl.is_zero() {
            return Err(Error::bad_parameter("rotation durations must be positive"));
        }
        Ok(Self {
            overlap,
            cleanup,
            trust_view_ttl,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationStatus {
    pub phase: RotationPhase,
    pub generation: u64,
    pub prepared_generation: Option<u64>,
    pub previous_generation: Option<u64>,
    pub overlap_deadline: Option<SystemTime>,
    /// Fixed deadline through which views may still authorize the old generation.
    pub old_only_until: Option<SystemTime>,
    pub cleanup_deadline: Option<SystemTime>,
    pub operation_id: String,
    pub pending_consumers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTrustView {
    pub cluster: String,
    pub ca_type: CaType,
    pub phase: RotationPhase,
    pub generation: u64,
    pub prepared_generation: Option<u64>,
    pub prepared_public_keys: Vec<String>,
    pub operation_id: String,
    pub authority_revision: String,
    pub issued_at: SystemTime,
    pub valid_until: SystemTime,
    pub overlap_deadline: Option<SystemTime>,
    pub public_keys: Vec<String>,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct TrustView(Arc<VerifiedTrust>);

#[derive(Debug)]
struct VerifiedTrust {
    signed: SignedTrustView,
    observed: Mutex<Option<SystemTime>>,
}

impl TrustView {
    fn new(signed: SignedTrustView) -> Self {
        Self(Arc::new(VerifiedTrust {
            signed,
            observed: Mutex::new(None),
        }))
    }

    pub fn check(&self, now: SystemTime) -> Result<()> {
        let mut observed = self.0.observed.lock();
        // Sample after locking: concurrent callers can arrive out of timestamp order.
        let wall_now = SystemTime::now();
        let now = now.max(wall_now);
        let signed = &self.0.signed;
        if now < signed.issued_at
            || now >= signed.valid_until
            || observed.is_some_and(|last| wall_now < last || last >= signed.valid_until)
        {
            // Expiry and clock uncertainty are terminal for every clone of this snapshot.
            *observed = Some(signed.valid_until);
            return Err(Error::access_denied(
                "trust view expired or clock continuity was lost",
            ));
        }
        // Deadline evaluation may use a caller's later sample; continuity must
        // compare samples from the same locked wall-clock source.
        *observed = Some(wall_now);
        Ok(())
    }
    pub fn cluster(&self) -> &str {
        &self.0.signed.cluster
    }
    pub fn ca_type(&self) -> CaType {
        self.0.signed.ca_type
    }
    pub fn phase(&self) -> RotationPhase {
        self.0.signed.phase
    }
    pub fn generation(&self) -> u64 {
        self.0.signed.generation
    }
    pub fn prepared_generation(&self) -> Option<u64> {
        self.0.signed.prepared_generation
    }
    pub fn prepared_public_keys(&self) -> &[String] {
        &self.0.signed.prepared_public_keys
    }
    pub fn public_keys(&self) -> &[String] {
        &self.0.signed.public_keys
    }
    pub fn valid_until(&self) -> SystemTime {
        self.0.signed.valid_until
    }
    pub fn overlap_deadline(&self) -> Option<SystemTime> {
        self.0.signed.overlap_deadline
    }
    pub fn as_signed(&self) -> &SignedTrustView {
        &self.0.signed
    }
    pub fn into_signed(self) -> SignedTrustView {
        match Arc::try_unwrap(self.0) {
            Ok(snapshot) => snapshot.signed,
            Err(shared) => shared.signed.clone(),
        }
    }
}

impl SignedTrustView {
    fn certificate_pem(value: &str) -> Result<x509_parser::pem::Pem> {
        let (remaining, pem) = x509_parser::pem::parse_x509_pem(value.as_bytes())
            .map_err(|_| Error::access_denied("invalid trust certificate PEM"))?;
        if pem.label != "CERTIFICATE" || !remaining.iter().all(u8::is_ascii_whitespace) {
            return Err(Error::access_denied(
                "trust key must contain exactly one certificate",
            ));
        }
        Ok(pem)
    }
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let Self {
            cluster,
            ca_type,
            phase,
            generation,
            prepared_generation,
            prepared_public_keys,
            operation_id,
            authority_revision,
            issued_at,
            valid_until,
            overlap_deadline,
            public_keys,
            signature: _,
        } = self;
        serde_json::to_vec(&(
            "pw-ca-trust-v1",
            cluster,
            ca_type,
            phase,
            generation,
            prepared_generation,
            prepared_public_keys,
            operation_id,
            authority_revision,
            issued_at,
            valid_until,
            overlap_deadline,
            public_keys,
        ))
        .map_err(|_| Error::internal("trust view encode"))
    }

    /// Compare accepted metadata without requiring an expired predecessor to become live again.
    pub fn check_replacement(&self, next: &Self) -> Result<()> {
        if self.cluster != next.cluster
            || self.ca_type != next.ca_type
            || next.generation < self.generation
            || next.issued_at < self.issued_at
        {
            return Err(Error::access_denied(
                "trust view scope or issuance rollback",
            ));
        }
        if self.operation_id == next.operation_id {
            if self.overlap_deadline != next.overlap_deadline {
                return Err(Error::access_denied("CA operation cutoff changed"));
            }
            if next.generation > self.generation
                && (self.phase != RotationPhase::Prepared
                    || self.prepared_generation != Some(next.generation)
                    || self.prepared_public_keys.first() != next.public_keys.first()
                    || !matches!(
                        next.phase,
                        RotationPhase::Committed | RotationPhase::Retiring | RotationPhase::Retired
                    ))
            {
                return Err(Error::access_denied(
                    "CA commit does not match prepared generation",
                ));
            }
        }
        if next.generation == self.generation {
            if self.public_keys.first() != next.public_keys.first() {
                return Err(Error::access_denied("CA generation changed its public key"));
            }
            if self.operation_id == next.operation_id {
                let rank = |phase| match phase {
                    RotationPhase::Stable => 0,
                    RotationPhase::Prepared => 1,
                    RotationPhase::Committed => 2,
                    RotationPhase::Retiring => 3,
                    RotationPhase::Retired => 4,
                };
                if rank(next.phase) < rank(self.phase)
                    || next.overlap_deadline != self.overlap_deadline
                    || next.prepared_generation != self.prepared_generation
                    || next.prepared_public_keys != self.prepared_public_keys
                {
                    return Err(Error::access_denied("CA phase rollback or cutoff mutation"));
                }
            } else if !matches!(self.phase, RotationPhase::Stable | RotationPhase::Retired)
                || next.phase != RotationPhase::Prepared
            {
                return Err(Error::access_denied(
                    "CA operation changed before retirement",
                ));
            }
        }
        Ok(())
    }
    pub fn verify(
        self,
        recovery_ca_pem: &str,
        expected_cluster: &str,
        class: CaType,
        now: SystemTime,
    ) -> Result<TrustView> {
        if self.cluster != expected_cluster || self.ca_type != class || self.public_keys.is_empty()
        {
            return Err(Error::access_denied("trust view scope mismatch"));
        }
        let staged = self.prepared_generation.is_some()
            && self.prepared_generation == self.generation.checked_add(1)
            && self.prepared_public_keys.len() == 1;
        let unstaged = self.prepared_generation.is_none() && self.prepared_public_keys.is_empty();
        let shape = match self.phase {
            RotationPhase::Stable => {
                self.generation == 1
                    && self.public_keys.len() == 1
                    && self.overlap_deadline.is_none()
                    && unstaged
            }
            RotationPhase::Prepared => {
                self.public_keys.len() == 1
                    && staged
                    && self
                        .overlap_deadline
                        .is_some_and(|cutoff| self.valid_until <= cutoff)
            }
            RotationPhase::Committed => {
                unstaged
                    && self.overlap_deadline.is_some_and(|cutoff| {
                        (self.public_keys.len() == 2
                            && self.issued_at < cutoff
                            && self.valid_until <= cutoff)
                            || (self.public_keys.len() == 1 && self.issued_at >= cutoff)
                    })
            }
            RotationPhase::Retiring | RotationPhase::Retired => {
                unstaged
                    && self.public_keys.len() == 1
                    && self
                        .overlap_deadline
                        .is_some_and(|cutoff| self.issued_at >= cutoff)
            }
        };
        if self.signature.is_empty()
            || self.valid_until <= self.issued_at
            || self.generation == 0
            || self.authority_revision.is_empty()
            || self.operation_id.is_empty()
            || !shape
        {
            return Err(Error::access_denied(
                "trust view has invalid phase, signature, or lifetime",
            ));
        }
        let anchor = Self::certificate_pem(recovery_ca_pem)?;
        let der = &anchor.contents;
        use x509_parser::prelude::FromDer;
        let (remaining, certificate) = x509_parser::certificate::X509Certificate::from_der(der)
            .map_err(|_| Error::access_denied("invalid recovery anchor certificate"))?;
        if !remaining.is_empty() || !certificate.is_ca() {
            return Err(Error::access_denied(
                "recovery anchor is not a CA certificate",
            ));
        }
        let seconds = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::access_denied("recovery anchor clock precedes epoch"))?
            .as_secs();
        let timestamp = i64::try_from(seconds)
            .map_err(|_| Error::access_denied("recovery anchor clock range"))?;
        let timestamp = x509_parser::time::ASN1Time::from_timestamp(timestamp)
            .map_err(|_| Error::access_denied("recovery anchor clock range"))?;
        if !certificate.validity().is_valid_at(timestamp) {
            return Err(Error::access_denied(
                "enrolled recovery anchor is not currently valid",
            ));
        }
        let spki = certificate.public_key();
        if !is_mldsa87(&spki.algorithm)
            || !is_mldsa87(&certificate.signature_algorithm)
            || !is_mldsa87(&certificate.tbs_certificate.signature)
            || spki.subject_public_key.unused_bits != 0
        {
            return Err(Error::access_denied(
                "recovery anchor algorithm is not ML-DSA-87",
            ));
        }
        let signature = base64::engine::general_purpose::STANDARD
            .decode(&self.signature)
            .map_err(|_| Error::access_denied("invalid trust view signature"))?;
        use aws_lc_rs::signature::VerificationAlgorithm;
        aws_lc_rs::signature::ML_DSA_87
            .verify_sig(spki.subject_public_key.as_ref(), &self.signing_bytes()?, &signature)
            .map_err(|_| Error::access_denied("trust view signature mismatch"))?;
        for public in self.public_keys.iter().chain(&self.prepared_public_keys) {
            match class {
                CaType::Tls => {
                    let pem = Self::certificate_pem(public)?;
                    let (remaining, ca) =
                        x509_parser::certificate::X509Certificate::from_der(&pem.contents)
                            .map_err(|_| Error::access_denied("invalid live TLS trust key"))?;
                    if !remaining.is_empty() || !ca.is_ca() || pem.contents == *der {
                        return Err(Error::access_denied(
                            "live TLS trust requires a distinct CA certificate",
                        ));
                    }
                }
                CaType::Jwt => {
                    jsonwebtoken::DecodingKey::from_ec_pem(public.as_bytes())
                        .map_err(|_| Error::access_denied("invalid live JWT trust key"))?;
                }
                CaType::Ssh => {
                    ssh_key::PublicKey::from_openssh(public)
                        .map_err(|_| Error::access_denied("invalid live SSH trust key"))?;
                }
            }
        }
        let view = TrustView::new(self);
        view.check(now)?;
        Ok(view)
    }
}

/// A PEM-encoded certificate and its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPair {
    pub cert_pem: String,
    pub key_pem: String,
    /// Accepted audit authorization for the exact certificate issuance operation.
    pub release_ref: pw_audit::ReleaseRef,
}
/// Scope of the one Kubernetes connection released by an accepted TLS operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeConnectScope {
    pub target_digest: String,
    pub policy_revision: String,
}

/// Secret-free provenance for an accepted locally issued TLS certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialOrigin {
    pub operation_id: String,
    pub credential_id: String,
    pub expires: SystemTime,
    pub kube_connect: Option<KubeConnectScope>,
    index_key: String,
    operation_key: String,
    index_revision: String,
    checks: Vec<Condition>,
}

impl CredentialOrigin {
    /// Retain accepted provenance and account epochs. Delegated connections also
    /// retain the parent and policy predicates that survived challenge consumption.
    pub fn authority_conditions(&self) -> Vec<Condition> {
        let mut checks = self.checks.clone();
        checks.extend([
            Condition::Revision {
                key: self.index_key.clone(),
                revision: self.index_revision.clone(),
            },
            Condition::Revision {
                key: self.operation_key.clone(),
                revision: self.index_revision.clone(),
            },
        ]);
        checks
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CredentialOriginRecord {
    fingerprint: String,
    subject: String,
    operation_id: String,
    credential_id: String,
    expires: SystemTime,
    release_ref: ReleaseRef,
}

const CREDENTIAL_ORIGIN_PREFIX: &str = "/ca/credential-origins/";

fn origin_key(fingerprint: &str) -> String {
    format!("{CREDENTIAL_ORIGIN_PREFIX}{fingerprint}")
}

/// Resolve accepted provenance for a verified TLS leaf fingerprint.
pub async fn credential_origin(
    backend: &dyn Backend,
    audit: &dyn Log,
    fingerprint: &str,
) -> Result<CredentialOrigin> {
    if !audit.is_bound_to(backend) {
        return Err(Error::access_denied("CA backend and audit log differ"));
    }
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::bad_parameter("invalid TLS certificate fingerprint"));
    }
    let key = origin_key(fingerprint);
    let item = backend.get(&key).await?;
    let record: CredentialOriginRecord = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid TLS credential provenance index"))?;
    if record.fingerprint != fingerprint {
        return Err(Error::access_denied(
            "TLS credential provenance fingerprint mismatch",
        ));
    }
    let receipt = audit.check_release(&record.release_ref).await?;
    if receipt.operation_id != record.operation_id
        || receipt.phase != "outcome"
        || record.release_ref.phase != "outcome"
        || receipt.committed_revision != item.revision
    {
        return Err(Error::access_denied(
            "TLS credential provenance is not the accepted revision",
        ));
    }
    let operation_key = format!("/ca/operations/{}", digest(record.operation_id.as_bytes()));
    let operation_item = backend.get(&operation_key).await?;
    let operation: OperationRecord = serde_json::from_slice(&operation_item.value)
        .map_err(|_| Error::access_denied("invalid TLS issuance operation record"))?;
    let certificate = operation
        .public_certificate
        .as_deref()
        .ok_or_else(|| Error::access_denied("TLS issuance certificate is unavailable"))?;
    if operation_item.revision != item.revision
        || operation.phase != CaOperationState::Committed
        || !operation.accepted
        || operation.release_ref != record.release_ref
        || operation.credential_id.as_deref() != Some(record.credential_id.as_str())
        || operation.expires != Some(record.expires)
        || digest(&pem_to_der(certificate)?) != fingerprint
    {
        return Err(Error::access_denied(
            "TLS credential provenance does not match accepted issuance",
        ));
    }
    let subject_epoch = pw_locks::revocation::subject_key(&record.subject);
    if !operation.checks.iter().any(|check| {
        pw_locks::revocation::subject_epoch_condition(check) == Some(subject_epoch.as_str())
    }) {
        return Err(Error::access_denied(
            "TLS credential lacks account epoch authority",
        ));
    }
    // finish() removes predicates consumed by issuance. Keep the remaining session,
    // connector and policy fences for a pending transport approval.
    let mut checks = operation.checks;
    if operation.kube_connect.is_none() {
        checks.retain(|c| pw_locks::revocation::subject_epoch_condition(c).is_some());
    }
    Ok(CredentialOrigin {
        operation_id: record.operation_id,
        credential_id: record.credential_id,
        expires: record.expires,
        kube_connect: operation.kube_connect,
        index_key: key,
        operation_key,
        index_revision: item.revision,
        checks,
    })
}
/// Commit one transport receipt with the verified origin and live policy conditions.
pub async fn spend_kube_receipt(
    audit: &dyn Log,
    fingerprint: &str,
    expires: SystemTime,
    mut checks: Vec<Condition>,
) -> Result<()> {
    if expires <= SystemTime::now() {
        return Err(Error::access_denied("delegated TLS receipt expired"));
    }
    let marker_key = format!("/ca/kube/spent/{fingerprint}");
    checks.push(Condition::Absent {
        key: marker_key.clone(),
    });
    let operation_id = format!("kube:transport:{fingerprint}:{}", uuid::Uuid::new_v4());
    audit
        .commit(
            AuditIntent::new(
                AuditEvent::new("ca.kube.receipt_spent")
                    .for_operation(&operation_id, "spend")
                    .with("fingerprint", fingerprint),
                checks.clone(),
                Some(expires),
            ),
            Batch {
                operation_id,
                checks,
                writes: vec![Mutation::Put(
                    Item::new(marker_key, fingerprint).with_expiry(expires),
                )],
            },
        )
        .await
        .map_err(|_| Error::access_denied("delegated TLS receipt already spent"))?;
    Ok(())
}

/// Resolve the identity carried by an accepted TLS credential operation.
pub async fn accepted_tls_identity(
    backend: &dyn Backend,
    audit: &dyn Log,
    operation_id: &str,
    credential_id: &str,
    expires: SystemTime,
) -> Result<(Identity, SystemTime)> {
    if !audit.is_bound_to(backend) || operation_id.is_empty() || credential_id.is_empty() {
        return Err(Error::access_denied("invalid parent TLS provenance"));
    }
    let key = format!("/ca/operations/{}", digest(operation_id.as_bytes()));
    let item = backend.get(&key).await?;
    let record: OperationRecord = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid parent TLS operation"))?;
    let certificate = record.public_certificate.as_deref()
        .ok_or_else(|| Error::access_denied("parent TLS certificate is unavailable"))?;
    let deadline = record.expires
        .ok_or_else(|| Error::access_denied("parent TLS expiry is unavailable"))?;
    let receipt = audit.check_release(&record.release_ref).await?;
    let certificate_hash = digest(certificate.as_bytes());
    if record.release_ref.operation_id != operation_id
        || receipt.operation_id != operation_id
        || receipt.phase != "outcome"
        || record.release_ref.phase != "outcome"
        || receipt.committed_revision != item.revision
        || record.phase != CaOperationState::Committed
        || !record.accepted
        || record.credential_id.as_deref() != Some(credential_id)
        || deadline != expires
        || record.result_hash.as_deref() != Some(certificate_hash.as_str())
    {
        return Err(Error::access_denied("parent TLS operation is not accepted"));
    }
    let identity = pw_identity::parse_cert_der(&pem_to_der(certificate)?)?.identity;
    if identity.username.is_empty() || deadline <= SystemTime::now() {
        return Err(Error::access_denied("parent TLS credential expired"));
    }
    Ok((identity, deadline))
}

/// Request for a TLS client/leaf certificate.
#[derive(Debug, Clone, Serialize)]
pub struct TlsCertReq {
    pub operation_id: String,
    pub actor: String,
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub cluster: String,
    pub ttl: Duration,
    pub expires: Option<SystemTime>,
    pub renewable: bool,
    pub bot_name: Option<String>,
    pub pinned_ip: Option<std::net::IpAddr>,
    pub route_to_app: Option<RouteToApp>,
    pub route_to_database: Option<RouteToDatabase>,
    pub route_to_cluster: Option<String>,
    pub bot_instance: Option<String>,
    pub generation: Option<u64>,
    pub host_binding: Option<pw_identity::HostBinding>,
    pub mfa_verified: bool,
    pub checks: Vec<Condition>,
}

/// A single-use delegated TLS admission.  The only backend effect permitted by
/// this capability is deleting an action challenge during the signing journal.
#[derive(Debug)]
pub struct TlsAdmission {
    mutation: Mutation,
    operation_id: String,
    actor: String,
    request_digest: String,
    kube_connect: Option<KubeConnectScope>,
}

impl TlsAdmission {
    pub fn new(
        mutation: Mutation,
        operation_id: String,
        actor: String,
        request_digest: String,
        kube_connect: Option<KubeConnectScope>,
    ) -> Result<Self> {
        if !matches!(&mutation, Mutation::Delete { key, expected_revision: Some(rev) }
            if !rev.is_empty() && key.strip_prefix("/actions/challenges/")
                .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())))
            || operation_id.is_empty()
            || actor.is_empty()
            || request_digest.is_empty()
        {
            return Err(Error::access_denied("invalid TLS admission capability"));
        }
        Ok(Self {
            mutation,
            operation_id,
            actor,
            request_digest,
            kube_connect,
        })
    }

}

/// Stable SHA-256 digest used when binding authorization to serialized requests.
pub fn canonical_digest<T: Serialize>(value: &T) -> Result<String> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::internal("canonical digest encode"))?;
    Ok(hex::encode(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()))
}

/// Request for an SSH user certificate.
#[derive(Debug, Clone, Serialize)]
pub struct SshUserReq {
    pub operation_id: String,
    pub actor: String,
    pub username: String,
    pub principals: Vec<String>,
    pub ttl: Duration,
    pub expires: Option<SystemTime>,
    pub checks: Vec<Condition>,
}

/// Request for an SSH host certificate.
#[derive(Debug, Clone, Serialize)]
pub struct SshHostReq {
    pub operation_id: String,
    pub actor: String,
    pub node_name: String,
    pub principals: Vec<String>,
    pub ttl: Duration,
    pub expires: Option<SystemTime>,
    pub checks: Vec<Condition>,
}

/// Request for an application JWT.
#[derive(Debug, Clone, Serialize)]
pub struct JwtAppReq {
    pub operation_id: String,
    pub actor: String,
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub app_name: String,
    pub session_id: String,
    pub audience: String,
    pub ttl: Duration,
    pub expires: Option<SystemTime>,
    pub checks: Vec<Condition>,
}

/// Durable, secret-free CA operation phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaOperationState {
    Pending,
    EffectStarted,
    Committed,
    Failed,
    Indeterminate,
}

/// Actor-authorized, secret-free operation status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaOperationStatus {
    pub operation_id: String,
    pub actor: String,
    pub request_hash: String,
    pub state: CaOperationState,
    pub credential_id: Option<String>,
    pub expires: Option<SystemTime>,
    pub result_hash: Option<String>,
    pub public_certificate: Option<String>,
    pub release_ref: Option<ReleaseRef>,
    pub release_checks: Vec<Condition>,
}
/// JWT claims issued for app access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppJwtClaims {
    pub sub: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub app_name: String,
    pub session_id: String,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

/// The certificate authority contract.
#[async_trait]
pub trait Issuer: Send + Sync {
    async fn issue_tls(&self, req: TlsCertReq) -> Result<CertPair>;
    async fn issue_tls_admitted(&self, req: TlsCertReq, spend: TlsAdmission) -> Result<CertPair> {
        let _ = (req, spend);
        Err(Error::access_denied("atomic delegated TLS admission is not supported"))
    }
    /// Sign a caller-held key represented by a PKCS#10 CSR. Implementations must never return
    /// private key material for this entry point.
    async fn issue_tls_csr(&self, req: TlsCertReq, csr_pem: &str) -> Result<CertPair> {
        let _ = (req, csr_pem);
        Err(Error::bad_parameter("CSR issuance is not supported by this issuer"))
    }
    async fn issue_ssh_user(&self, req: SshUserReq) -> Result<CertPair>;
    async fn issue_ssh_host(&self, req: SshHostReq) -> Result<CertPair>;
    async fn issue_jwt_app(&self, req: JwtAppReq) -> Result<(String, SystemTime)>;
    async fn rotate(
        &self,
        t: CaType,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<()>;
    async fn ca_certs(&self, t: CaType) -> Result<Vec<String>>;
    async fn jwt_signer(&self) -> Result<JwtSigner>;
    async fn operation_status(&self, operation_id: &str, actor: &str) -> Result<CaOperationStatus>;
    async fn trust_view(&self, t: CaType) -> Result<TrustView>;
    async fn rotation_status(&self, t: CaType) -> Result<RotationStatus>;
    async fn reconcile_rotations(&self) -> Result<()>;
    async fn acknowledge_trust(
        &self,
        view: SignedTrustView,
        consumer_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<()>;
    async fn recovery_anchor(&self) -> Result<String>;
    async fn issue_recovery_tls(&self, req: RecoveryTlsReq) -> Result<CertPair>;
}

#[derive(Clone, Serialize, Deserialize)]
struct TlsCa {
    cert_pem: String,
    key_sealed: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct JwtCa {
    kid: String,
    public_pem: String,
    private_sealed: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SshCa {
    private_sealed: Vec<u8>,
    public_openssh: String,
}

struct SshSubject<'a> {
    cert_type: ssh_key::certificate::CertType,
    key_id: &'a str,
    principals: &'a [String],
}
#[derive(Clone, Serialize, Deserialize)]
struct RecoveryCa {
    cert_pem: String,
    key_sealed: Vec<u8>,
    release_ref: ReleaseRef,
}

pub struct CertAuthority {
    state: Arc<AuthorityStore>,
    enc: Arc<Encryptor>,
    tls: RwLock<Arc<ClassState<TlsCa>>>,
    jwt: RwLock<Arc<ClassState<JwtCa>>>,
    ssh: RwLock<Arc<ClassState<SshCa>>>,
    policy: RotationPolicy,
    recovery: Arc<RecoveryCa>,
}

struct AuthorityStore {
    cluster: String,
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    status: AuthorityStatus,
    monitor: AuthorityTask,
    class_writers: [tokio::sync::Mutex<()>; 3],
    clock_writer: tokio::sync::Mutex<()>,
    clock_seen: Mutex<Option<SystemTime>>,
}

impl CertAuthority {
    pub async fn load_or_init(
        cluster: impl Into<String>,
        enc: impl Into<Arc<Encryptor>>,
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
    ) -> Result<Self> {
        Self::load_or_init_with_policy(cluster, enc, backend, audit, RotationPolicy::default())
            .await
    }

    pub async fn load_or_init_with_policy(
        cluster: impl Into<String>,
        enc: impl Into<Arc<Encryptor>>,
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        policy: RotationPolicy,
    ) -> Result<Self> {
        let enc = enc.into();
        RotationPolicy::new(policy.overlap, policy.cleanup, policy.trust_view_ttl)?;
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied("CA backend and audit log differ"));
        }
        let cluster = cluster.into();
        let status = AuthorityStatus::default();
        let monitor_backend = backend.clone();
        let monitor_status = status.clone();
        let monitor_cluster = cluster.clone();
        let monitor = AuthorityTask::spawn(
            "CA genesis authority monitor",
            move |cancel| async move {
                let mut revision = None;
                loop {
                    let result: Result<()> = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(()),
                        result = async {
                            let (mut watch, snapshot) = AuthorityWatch::open(
                                monitor_backend.clone(), GENESIS_KEY, monitor_status.clone(), Vec::new(),
                            ).await?;
                            revision = validate_genesis_snapshot(
                                &snapshot.items, &monitor_cluster, revision.as_deref(),
                            )?;
                            watch.applied()?;
                            loop {
                                let change = watch.next().await?;
                                let pw_backend::Event::Put(item) = change.event else {
                                    return Err(Error::access_denied("CA genesis was removed"));
                                };
                                revision = validate_genesis_snapshot(
                                    std::slice::from_ref(&item), &monitor_cluster, revision.as_deref(),
                                )?;
                                watch.applied()?;
                            }
                        } => result,
                    };
                    match result {
                        Err(Error::Unavailable(_)) | Err(Error::HistoryUnavailable(_)) => {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return Ok(()),
                                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                        }
                        Err(error) => return Err(error),
                        Ok(()) => return Err(Error::internal("CA authority monitor returned")),
                    }
                }
            },
        );
        let state = Arc::new(AuthorityStore {
            cluster,
            backend,
            audit,
            status,
            monitor,
            class_writers: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            clock_writer: tokio::sync::Mutex::new(()),
            clock_seen: Mutex::new(Some(SystemTime::now())),
        });
        state.monitor.wait_ready(&state.status).await?;
        let initialized = async {
            let (genesis, revision) = state.genesis().await?;
            let tls = state
                .initialize(CA_TLS_KEY, &genesis.tls, &revision, || {
                    generate_tls_ca(&state.cluster, &enc)
                })
                .await?;
            let jwt = state
                .initialize(CA_JWT_KEY, &genesis.jwt, &revision, || {
                    generate_jwt_ca(&enc)
                })
                .await?;
            let ssh = state
                .initialize(CA_SSH_KEY, &genesis.ssh, &revision, || {
                    generate_ssh_ca(&enc)
                })
                .await?;
            for ca in tls.classes.values() {
                enc.open(&ca.key_sealed)?;
            }
            for ca in jwt.classes.values() {
                enc.open(&ca.private_sealed)?;
            }
            for ca in ssh.classes.values() {
                enc.open(&ca.private_sealed)?;
            }
            Ok::<_, Error>((tls, jwt, ssh))
        }
        .await;
        let (tls, jwt, ssh) = match initialized {
            Ok(material) => material,
            Err(error) => {
                state.monitor.cancel();
                state
                    .monitor
                    .supervise(tokio_util::sync::CancellationToken::new())
                    .await?;
                return Err(error);
            }
        };
        let recovery = Arc::new(load_or_create_recovery(&state, &enc).await?);
        Ok(Self {
            state,
            enc,
            tls: RwLock::new(tls),
            jwt: RwLock::new(jwt),
            ssh: RwLock::new(ssh),
            policy,
            recovery,
        })
    }
    pub async fn supervise(&self, shutdown: tokio_util::sync::CancellationToken) -> Result<()> {
        self.state.monitor.supervise(shutdown).await
    }

    pub fn cache_state(&self) -> pw_backend::authority::CacheState {
        self.state.status.state()
    }
}
pub struct RecoveryTlsReq {
    pub operation_id: String,
    pub actor: String,
    pub name: String,
    pub dns_names: Vec<String>,
    pub ttl: Duration,
    pub checks: Vec<Condition>,
}

impl CertAuthority {
    pub async fn recovery_anchor(&self) -> Result<String> {
        Ok(self.recovery.cert_pem.clone())
    }
    pub async fn issue_recovery_tls(&self, req: RecoveryTlsReq) -> Result<CertPair> {
        if req.name.is_empty() || req.actor.is_empty() {
            return Err(Error::bad_parameter(
                "recovery certificate name and actor are required",
            ));
        }
        let deadline = issuance_deadline(req.ttl, None)?;
        let mut recovery_checks = req.checks;
        recovery_checks.extend(
            pw_locks::revocation::subject_conditions(&self.state.backend, &req.name).await?,
        );
        let authority: Vec<Condition> = recovery_checks
            .iter()
            .filter(|condition| pw_locks::revocation::subject_epoch_condition(condition).is_some())
            .cloned()
            .collect();
        let serial = *uuid::Uuid::new_v4().as_bytes();
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Tls,
                credential_id: Some(hex::encode(serial)),
                id: &req.operation_id,
                action: "ca.recovery_cert.issued",
                actor: &req.actor,
                resource: &req.name,
                arguments: &(&req.name, &req.dns_names, req.ttl),
                checks: recovery_checks,
                expires: Some(deadline),
                kube_connect: None,
            })
            .await?;
        let ca_key_pem = String::from_utf8(self.enc.open(&self.recovery.key_sealed)?)
            .map_err(|e| Error::internal(format!("recovery key utf8: {e}")))?;
        let ca_key = load_mldsa_key(&ca_key_pem)?;
        let issuer = rcgen::Issuer::from_ca_cert_pem(&self.recovery.cert_pem, &ca_key)
            .map_err(|e| Error::internal(format!("recovery cert issuer: {e}")))?;
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
            .map_err(|e| Error::internal(format!("recovery leaf keygen: {e}")))?;
        let mut params = rcgen::CertificateParams::new(req.dns_names)
            .map_err(|e| Error::bad_parameter(format!("recovery certificate names: {e}")))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, req.name);
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "ca-recovery");
        params.distinguished_name.push(
            rcgen::DnType::CustomDnType(vec![2, 5, 4, 9]),
            self.state.cluster.clone(),
        );
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_ROLES)?,
                serde_json::to_vec(&["ca-recovery"])
                    .map_err(|_| Error::internal("recovery roles encode"))?,
            ));
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_SUBJECT_AUTHORITY)?,
                serde_json::to_vec(&authority)
                    .map_err(|_| Error::internal("recovery authority claims"))?,
            ));
        params.not_before = offset_dt(started.operation.created)?;
        params.not_after = offset_dt(deadline)?;
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| Error::internal(format!("recovery leaf sign: {e}")))?;
        let cert_pem = cert.pem();
        self.state
            .finish(
                &started,
                Vec::new(),
                &digest(cert_pem.as_bytes()),
                Some(cert_pem.clone()),
            )
            .await?;
        if self.state.observe_time().await? >= deadline {
            return Err(Error::access_denied(
                "recovery certificate expired before release",
            ));
        }
        Ok(CertPair {
            cert_pem,
            key_pem: leaf_key.serialize_pem(),
            release_ref: started.operation.outcome_event().release_ref(),
        })
    }
}

pub struct JwtSigningRequest<'a, T: Serialize + Sync> {
    pub operation_id: &'a str,
    pub actor: &'a str,
    pub resource: &'a str,
    pub claims: &'a T,
    pub checks: Vec<Condition>,
    pub expires: Option<SystemTime>,
}

pub struct SignedJwt {
    pub token: String,
    pub release_ref: ReleaseRef,
}

/// A reusable handle to one immutable key revision, not permission to sign.
/// Every execution still needs a fresh one-shot claim and accepted outcome.
pub struct JwtSigner {
    state: Arc<AuthorityStore>,
    enc: Arc<Encryptor>,
    snapshot: Arc<ClassState<JwtCa>>,
    continuity: pw_backend::authority::ContinuityLease,
    trust: TrustView,
}
impl JwtSigner {
    pub fn authority_condition(&self) -> Condition {
        Condition::Revision {
            key: CA_JWT_KEY.into(),
            revision: self.snapshot.revision.clone(),
        }
    }

    pub fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        std::ptr::addr_eq(
            Arc::as_ptr(&self.state.backend),
            backend as *const dyn Backend,
        )
    }

    /// Verify against one accepted key snapshot and carry its authority to the consumer's
    /// conditional boundary. The issuer and algorithm are fixed by this CA, not token headers.
    pub async fn verify<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        audience: &str,
    ) -> Result<(T, pw_backend::authority::AdmissionChecks)> {
        self.continuity.check()?;
        self.state.check_trust(&self.trust).await?;
        let now = SystemTime::now();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&[audience]);
        validation.set_issuer(std::slice::from_ref(&self.state.cluster));
        for generation in self.snapshot.live_generations(now)?.into_iter().flatten() {
            let ca = self
                .snapshot
                .classes
                .get(&generation)
                .ok_or_else(|| Error::access_denied("JWT verification generation absent"))?;
            let key = jsonwebtoken::DecodingKey::from_ec_pem(ca.public_pem.as_bytes())
                .map_err(|_| Error::unavailable("invalid accepted JWT verification key"))?;
            if let Ok(data) = jsonwebtoken::decode::<T>(token, &key, &validation) {
                self.continuity.check()?;
                self.state.check_trust(&self.trust).await?;
                return Ok((
                    data.claims,
                    pw_backend::authority::AdmissionChecks::new(
                        vec![self.authority_condition()],
                        self.continuity.clone(),
                    ),
                ));
            }
        }
        Err(Error::unauthenticated("invalid session token"))
    }

    pub async fn sign<T: Serialize + Sync>(
        &self,
        mut request: JwtSigningRequest<'_, T>,
    ) -> Result<SignedJwt> {
        self.continuity.check()?;
        self.state.check_trust(&self.trust).await?;
        use jsonwebtoken::{Algorithm, EncodingKey, Header};
        let ca = self.snapshot.newest()?;
        // Bind the actual encoded signing input, not a second serialization of caller data.
        let mut token = {
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some(ca.kid.clone());
            let header =
                serde_json::to_vec(&header).map_err(|_| Error::internal("JWT header encode"))?;
            let claims = serde_json::to_vec(request.claims)
                .map_err(|_| Error::bad_parameter("JWT claims encode"))?;
            let capacity = base64::encoded_len(header.len(), false)
                .and_then(|header| {
                    base64::encoded_len(claims.len(), false)
                        .and_then(|claims| header.checked_add(claims))
                })
                .and_then(|encoded| encoded.checked_add(88))
                .ok_or_else(|| Error::bad_parameter("JWT input is too large"))?;
            let mut token = String::with_capacity(capacity);
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode_string(&header, &mut token);
            token.push('.');
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode_string(&claims, &mut token);
            token
        };
        request.checks.push(self.authority_condition());
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Jwt,
                credential_id: None,
                id: request.operation_id,
                action: "jwt.signed",
                actor: request.actor,
                resource: request.resource,
                arguments: &(&token, request.expires),
                checks: request.checks,
                expires: request.expires,
                kube_connect: None,
            })
            .await?;
        let private = self.enc.open(&ca.private_sealed)?;
        let key = EncodingKey::from_ec_pem(&private)
            .map_err(|_| Error::internal("JWT signing key decode"))?;
        let signature = jsonwebtoken::crypto::sign(token.as_bytes(), &key, Algorithm::ES256)
            .map_err(|_| Error::internal("JWT signing failed"))?;
        token.push('.');
        token.push_str(&signature);
        let receipt = self
            .state
            .finish(&started, Vec::new(), &digest(token.as_bytes()), None)
            .await?;
        self.continuity.check()?;
        self.state.check_trust(&self.trust).await?;
        self.state.check_signing(&self.snapshot).await?;
        Ok(SignedJwt {
            token,
            release_ref: ReleaseRef {
                operation_id: receipt.operation_id,
                phase: receipt.phase,
            },
        })
    }
}

/// Borrowed serialization and owned deserialization share one immutable storage format.
#[derive(Serialize, Deserialize)]
struct PersistedSnapshot<'a, T> {
    cluster: Cow<'a, str>,
    release_ref: Cow<'a, ReleaseRef>,
    classes: T,
    #[serde(default)]
    metadata: Option<RotationMetadata>,
}

#[derive(Serialize, Deserialize)]
struct Genesis {
    cluster: String,
    tls: String,
    jwt: String,
    ssh: String,
}

const GENESIS_KEY: &str = "/ca/genesis";

fn decode_genesis(item: &Item, cluster: &str) -> Result<Genesis> {
    if item.key != GENESIS_KEY {
        return Err(Error::access_denied("invalid CA initialization key"));
    }
    let genesis: Genesis = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid CA initialization record"))?;
    if genesis.cluster != cluster {
        return Err(Error::access_denied("CA cluster configuration changed"));
    }
    if genesis.tls.is_empty() || genesis.jwt.is_empty() || genesis.ssh.is_empty() {
        return Err(Error::access_denied(
            "CA initialization contains an empty authority",
        ));
    }
    Ok(genesis)
}

fn validate_genesis_snapshot(
    items: &[Item],
    cluster: &str,
    expected: Option<&str>,
) -> Result<Option<String>> {
    match items {
        [] if expected.is_none() => Ok(None),
        [item] => {
            decode_genesis(item, cluster)?;
            if expected.is_some_and(|revision| revision != item.revision) {
                return Err(Error::access_denied("immutable CA genesis was replaced"));
            }
            Ok(Some(item.revision.clone()))
        }
        _ => Err(Error::access_denied(
            "CA genesis snapshot is missing or ambiguous",
        )),
    }
}

impl AuthorityStore {
    async fn genesis(&self) -> Result<(Genesis, String)> {
        let item = match self.backend.get(GENESIS_KEY).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => {
                let genesis = Genesis {
                    cluster: self.cluster.clone(),
                    tls: uuid::Uuid::new_v4().to_string(),
                    jwt: uuid::Uuid::new_v4().to_string(),
                    ssh: uuid::Uuid::new_v4().to_string(),
                };
                let value = serde_json::to_vec(&genesis)
                    .map_err(|_| Error::internal("CA initialization encode"))?;
                let result = self
                    .backend
                    .conditional_batch(Batch {
                        operation_id: uuid::Uuid::new_v4().to_string(),
                        checks: vec![Condition::Absent {
                            key: GENESIS_KEY.into(),
                        }],
                        writes: vec![Mutation::Put(Item::new(GENESIS_KEY, value))],
                    })
                    .await;
                match result {
                    Ok(receipt) => return Ok((genesis, receipt.commit_revision)),
                    Err(error) => match self.backend.get(GENESIS_KEY).await {
                        Ok(item) => item,
                        Err(_) => return Err(error),
                    },
                }
            }
            Err(error) => return Err(error),
        };
        let genesis = decode_genesis(&item, &self.cluster)?;
        Ok((genesis, item.revision))
    }

    async fn verify(&self, release: &ReleaseRef, revision: &str) -> Result<AuditReceipt> {
        let receipt = self.audit.check_release(release).await?;
        if receipt.operation_id != release.operation_id
            || receipt.phase != release.phase
            || receipt.committed_revision != revision
        {
            return Err(Error::access_denied("CA snapshot revision is not accepted"));
        }
        Ok(receipt)
    }

    async fn decode<T: DeserializeOwned>(&self, item: Item) -> Result<Arc<ClassState<T>>> {
        enum Generations<T> {
            Explicit(BTreeMap<u64, Arc<T>>),
            Legacy(Arc<T>),
        }
        // Deserialize map keys directly. An untagged enum's intermediate content loses JSON's
        // string-to-integer map-key conversion and rejects our own generation-indexed records.
        impl<'de, T: Deserialize<'de>> Deserialize<'de> for Generations<T> {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                struct Visitor<T>(std::marker::PhantomData<T>);
                impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Visitor<T> {
                    type Value = Generations<T>;
                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("explicit CA generations or a single legacy key")
                    }
                    fn visit_map<A: de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let mut classes = BTreeMap::new();
                        while let Some((generation, material)) = map.next_entry()? {
                            if classes.insert(generation, material).is_some() {
                                return Err(de::Error::custom("duplicate CA generation"));
                            }
                        }
                        Ok(Generations::Explicit(classes))
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let material = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::custom("empty legacy CA state"))?;
                        if seq.next_element::<de::IgnoredAny>()?.is_some() {
                            return Err(de::Error::custom("ambiguous legacy CA state"));
                        }
                        Ok(Generations::Legacy(material))
                    }
                }
                deserializer.deserialize_any(Visitor(std::marker::PhantomData))
            }
        }
        let snapshot: PersistedSnapshot<'_, Generations<T>> =
            serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid CA snapshot"))?;
        if snapshot.cluster != self.cluster {
            return Err(Error::access_denied(
                "CA snapshot does not match this cluster",
            ));
        }
        let classes = match snapshot.classes {
            Generations::Explicit(classes) => classes,
            Generations::Legacy(material) if snapshot.metadata.is_none() => {
                BTreeMap::from([(1, material)])
            }
            Generations::Legacy(_) => {
                return Err(Error::access_denied("ambiguous legacy CA snapshot"))
            }
        };
        let metadata = snapshot.metadata.unwrap_or_else(RotationMetadata::stable);
        self.verify(snapshot.release_ref.as_ref(), &item.revision)
            .await?;
        let state = Arc::new(ClassState {
            classes,
            revision: item.revision,
            metadata,
        });
        state.validate()?;
        Ok(state)
    }

    async fn initialize<T, F>(
        &self,
        key: &str,
        operation_id: &str,
        genesis_revision: &str,
        generate: F,
    ) -> Result<Arc<ClassState<T>>>
    where
        T: Serialize + DeserializeOwned + Send + Sync,
        F: FnOnce() -> Result<T>,
    {
        match self.backend.get(key).await {
            Ok(item) => return self.decode(item).await,
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let started = self
            .begin(OperationRequest {
                kind: OperationKind::Internal,
                credential_id: None,
                id: operation_id,
                action: "ca.genesis",
                actor: "system:ca-genesis",
                resource: key,
                arguments: &self.cluster,
                checks: vec![
                    Condition::Absent { key: key.into() },
                    Condition::Revision {
                        key: GENESIS_KEY.into(),
                        revision: genesis_revision.into(),
                    },
                ],
                expires: None,
                kube_connect: None,
            })
            .await?;
        let classes = BTreeMap::from([(1, Arc::new(generate()?))]);
        self.publish(
            key,
            classes,
            RotationMetadata::stable(),
            &started,
            Vec::new(),
        )
        .await
    }

    async fn pin<T: DeserializeOwned + Send + Sync>(
        &self,
        key: &str,
        cache: &RwLock<Arc<ClassState<T>>>,
    ) -> Result<Arc<ClassState<T>>> {
        let lease = self.status.lease()?;
        lease.check()?;
        let now = self.observe_time().await?;
        let item = self.backend.get(key).await.map_err(|error| match error {
            Error::NotFound(_) => Error::access_denied("CA snapshot is absent"),
            other => other,
        })?;
        let fresh = self.decode(item).await?;
        if fresh.metadata.observed_at.is_some_and(|last| now < last) {
            return Err(Error::access_denied(
                "CA clock precedes accepted phase state",
            ));
        }
        lease.check()?;
        let mut current = cache.write();
        if current.revision != fresh.revision {
            *current = fresh.clone();
        }
        Ok(fresh)
    }

    async fn publish<T: Serialize + Send + Sync>(
        &self,
        key: &str,
        classes: BTreeMap<u64, Arc<T>>,
        metadata: RotationMetadata,
        started: &StartedOperation,
        mut extra_writes: Vec<Mutation>,
    ) -> Result<Arc<ClassState<T>>> {
        let release_ref = started.operation.outcome_event().release_ref();
        let value = serde_json::to_vec(&PersistedSnapshot {
            cluster: Cow::Borrowed(self.cluster.as_str()),
            release_ref: Cow::Borrowed(&release_ref),
            classes: &classes,
            metadata: Some(metadata.clone()),
        })
        .map_err(|_| Error::internal("CA snapshot encode"))?;
        let result_hash = digest(&value);
        extra_writes.push(Mutation::Put(Item::new(key, value)));
        let receipt = self
            .finish(started, extra_writes, &result_hash, None)
            .await?;
        Ok(Arc::new(ClassState {
            classes,
            revision: receipt.committed_revision,
            metadata,
        }))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct OperationRecord {
    phase: CaOperationState,
    accepted: bool,
    actor: String,
    request_hash: String,
    release_ref: ReleaseRef,
    created: SystemTime,
    expires: Option<SystemTime>,
    checks: Vec<Condition>,
    credential_id: Option<String>,
    claim_id: Option<String>,
    result_hash: Option<String>,
    public_certificate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kube_connect: Option<KubeConnectScope>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
enum OperationKind {
    Tls,
    Ssh,
    Jwt,
    Internal,
}

struct OperationRequest<'a, T> {
    kind: OperationKind,
    id: &'a str,
    action: &'static str,
    actor: &'a str,
    resource: &'a str,
    arguments: &'a T,
    checks: Vec<Condition>,
    expires: Option<SystemTime>,
    credential_id: Option<String>,
    kube_connect: Option<KubeConnectScope>,
}

struct Operation {
    kind: OperationKind,
    id: String,
    action: &'static str,
    actor: String,
    resource: String,
    hash: String,
    key: String,
    checks: Vec<Condition>,
    expires: Option<SystemTime>,
    created: SystemTime,
    credential_id: Option<String>,
    kube_connect: Option<KubeConnectScope>,
}

/// Only the successful CAS owner can construct a value accepted by `finish`.
struct StartedOperation {
    operation: Operation,
    revision: String,
    continuity: pw_backend::authority::ContinuityLease,
}

impl Operation {
    fn event(&self, kind: &str, phase: &str) -> AuditEvent {
        AuditEvent::new(kind)
            .for_operation(&self.id, phase)
            .with("actor", self.actor.as_str())
            .with("resource", self.resource.as_str())
            .with("scope_hash", self.hash.as_str())
    }

    fn effect_event(&self) -> AuditEvent {
        let kind = if self.action == "cert.issued" {
            "cert.effect_authorized".into()
        } else {
            format!("{}.effect_authorized", self.action)
        };
        self.event(&kind, "effect")
    }

    fn outcome_event(&self) -> AuditEvent {
        self.event(self.action, "outcome")
    }
}

impl StartedOperation {
    fn deadline(&self) -> Result<SystemTime> {
        self.operation
            .expires
            .ok_or_else(|| Error::internal("issuance deadline is missing"))
    }
}

impl AuthorityStore {
    async fn begin<T: Serialize + Sync>(
        &self,
        input: OperationRequest<'_, T>,
    ) -> Result<StartedOperation> {
        let continuity = self.status.lease()?;
        continuity.check()?;
        let observed_at = self.observe_time().await?;
        let mut input = input;
        let genesis = self.backend.get(GENESIS_KEY).await?;
        input.checks.push(Condition::Revision {
            key: GENESIS_KEY.into(),
            revision: genesis.revision,
        });
        let hash = request_hash(&(
            "pw-ca-operation-v2",
            &self.cluster,
            input.kind,
            input.action,
            input.actor,
            input.resource,
            input.arguments,
            &input.checks,
            &input.credential_id,
        ))?;
        let mut operation = Operation {
            kind: input.kind,
            id: input.id.into(),
            action: input.action,
            actor: input.actor.into(),
            resource: input.resource.into(),
            hash,
            key: format!("/ca/operations/{}", digest(input.id.as_bytes())),
            checks: input.checks,
            expires: input.expires,
            created: observed_at,
            credential_id: input.credential_id,
            kube_connect: input.kube_connect,
        };
        // Freeze every nondeterministic value before audit preparation can persist its fingerprint.
        // This row contains no generated key or bearer credential and authorizes no effect.
        let proposal = OperationRecord {
            phase: CaOperationState::Pending,
            accepted: false,
            actor: operation.actor.clone(),
            request_hash: operation.hash.clone(),
            release_ref: operation
                .event("ca.operation_pending", "intent")
                .release_ref(),
            created: operation.created,
            expires: operation.expires,
            checks: operation.checks.clone(),
            credential_id: operation.credential_id.clone(),
            claim_id: None,
            result_hash: None,
            public_certificate: None,
            kube_connect: operation.kube_connect.clone(),
        };
        let item = match self.backend.get(&operation.key).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => {
                let item = Item::new(
                    &operation.key,
                    serde_json::to_vec(&proposal)
                        .map_err(|_| Error::internal("CA proposal encode"))?,
                );
                match self.backend.create(item).await {
                    Ok(item) => item,
                    Err(Error::AlreadyExists(_)) => self.backend.get(&operation.key).await?,
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        let mut record: OperationRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid CA operation record"))?;
        if record.actor != operation.actor {
            return Err(Error::access_denied("CA operation actor changed"));
        }
        if record.request_hash != operation.hash
            || record.release_ref.operation_id != operation.id
            || record.credential_id != operation.credential_id
            || record.checks != operation.checks
        {
            return Err(Error::already_exists("CA operation request changed"));
        }
        operation.created = record.created;
        operation.expires = record.expires;
        if matches!(
            record.phase,
            CaOperationState::Pending | CaOperationState::EffectStarted
        ) && operation
            .expires
            .is_some_and(|deadline| deadline <= SystemTime::now())
        {
            let state = if record.phase == CaOperationState::Pending {
                CaOperationState::Failed
            } else {
                CaOperationState::Indeterminate
            };
            self.terminate_operation(&operation, record, &item.revision, state)
                .await?;
            return Err(if state == CaOperationState::Failed {
                Error::access_denied("CA operation authorization expired")
            } else {
                Error::indeterminate(&operation.id)
            });
        }
        if record.accepted {
            let receipt = self.verify(&record.release_ref, &item.revision).await?;
            if receipt.scope_hash.as_deref() != Some(operation.hash.as_str()) {
                return Err(Error::access_denied("CA operation scope changed"));
            }
        }
        match record.phase {
            CaOperationState::Committed | CaOperationState::Indeterminate => {
                return Err(Error::indeterminate(&operation.id));
            }
            CaOperationState::Failed => {
                return Err(Error::access_denied(
                    "CA operation failed; use fresh authorization",
                ));
            }
            CaOperationState::EffectStarted => {
                self.terminate_operation(
                    &operation,
                    record,
                    &item.revision,
                    CaOperationState::Indeterminate,
                )
                .await?;
                return Err(Error::indeterminate(&operation.id));
            }
            CaOperationState::Pending => {}
        }
        let revision = if record.accepted {
            item.revision
        } else {
            record.accepted = true;
            let event = operation.event("ca.operation_pending", "intent");
            record.release_ref = event.release_ref();
            self.audit
                .commit(
                    AuditIntent::new(event, operation.checks.clone(), operation.expires),
                    Batch {
                        operation_id: format!("{}:intent", operation.id),
                        checks: vec![Condition::Revision {
                            key: operation.key.clone(),
                            revision: item.revision,
                        }],
                        writes: vec![Mutation::Put(Item::new(
                            &operation.key,
                            serde_json::to_vec(&record)
                                .map_err(|_| Error::internal("CA pending operation encode"))?,
                        ))],
                    },
                )
                .await?
                .committed_revision
        };
        // An audit commit is idempotent, not an exclusive execution claim. A separate CAS with
        // a unique owner prevents two callers receiving one receipt from both signing.
        record.phase = CaOperationState::EffectStarted;
        record.accepted = false;
        let claim_id = uuid::Uuid::new_v4().to_string();
        record.claim_id = Some(claim_id.clone());
        record.release_ref = operation.effect_event().release_ref();
        let mut checks = operation.checks.clone();
        checks.push(Condition::Revision {
            key: operation.key.clone(),
            revision,
        });
        let claim = self
            .backend
            .conditional_batch(Batch {
                operation_id: claim_id,
                checks,
                writes: vec![Mutation::Put(Item::new(
                    &operation.key,
                    serde_json::to_vec(&record)
                        .map_err(|_| Error::internal("CA effect claim encode"))?,
                ))],
            })
            .await?;
        record.accepted = true;
        let receipt = self
            .audit
            .commit(
                AuditIntent::new(
                    operation.effect_event(),
                    operation.checks.clone(),
                    operation.expires,
                ),
                Batch {
                    operation_id: format!("{}:effect", operation.id),
                    checks: vec![Condition::Revision {
                        key: operation.key.clone(),
                        revision: claim.commit_revision,
                    }],
                    writes: vec![Mutation::Put(Item::new(
                        &operation.key,
                        serde_json::to_vec(&record)
                            .map_err(|_| Error::internal("CA effect authorization encode"))?,
                    ))],
                },
            )
            .await?;
        continuity.check()?;
        Ok(StartedOperation {
            operation,
            revision: receipt.committed_revision,
            continuity,
        })
    }

    async fn terminate_operation(
        &self,
        operation: &Operation,
        mut record: OperationRecord,
        revision: &str,
        state: CaOperationState,
    ) -> Result<()> {
        let phase = match state {
            CaOperationState::Failed => "failed",
            CaOperationState::Indeterminate => "indeterminate",
            _ => return Err(Error::internal("invalid terminal CA state")),
        };
        record.phase = state;
        record.accepted = true;
        record.claim_id = None;
        record.public_certificate = None;
        record.result_hash = None;
        let event = operation.event(&format!("ca.operation_{phase}"), phase);
        record.release_ref = event.release_ref();
        // Failure receipts confer no signing authority. They remain publishable after the
        // original authorization expires, but cannot overwrite an advancing or committed row.
        self.audit
            .commit(
                AuditIntent::new(event, vec![], None),
                Batch {
                    operation_id: format!("{}:{phase}", operation.id),
                    checks: vec![Condition::Revision {
                        key: operation.key.clone(),
                        revision: revision.into(),
                    }],
                    writes: vec![Mutation::Put(Item::new(
                        &operation.key,
                        serde_json::to_vec(&record)
                            .map_err(|_| Error::internal("CA terminal operation encode"))?,
                    ))],
                },
            )
            .await?;
        Ok(())
    }

    async fn finish(
        &self,
        started: &StartedOperation,
        mut writes: Vec<Mutation>,
        result_hash: &str,
        public_certificate: Option<String>,
    ) -> Result<AuditReceipt> {
        let operation = &started.operation;
        let event = operation.outcome_event().with("result_hash", result_hash);
        let release_ref = event.release_ref();
        // A replaced authority is checked at commit, not required to retain its old revision
        // after publication. Untouched authority conditions remain release-time fences.
        let release_checks: Vec<_> = operation
            .checks
            .iter()
            .filter(|condition| {
                let key = match condition {
                    Condition::Absent { key }
                    | Condition::Present { key }
                    | Condition::Revision { key, .. } => key,
                };
                !writes.iter().any(|mutation| match mutation {
                    Mutation::Put(item) => &item.key == key,
                    Mutation::Delete { key: written, .. } => written == key,
                })
            })
            .cloned()
            .collect();
        let record = OperationRecord {
            phase: CaOperationState::Committed,
            accepted: true,
            actor: operation.actor.clone(),
            request_hash: operation.hash.clone(),
            release_ref: release_ref.clone(),
            created: operation.created,
            expires: operation.expires,
            checks: release_checks.clone(),
            credential_id: operation.credential_id.clone(),
            claim_id: None,
            result_hash: Some(result_hash.into()),
            public_certificate,
            kube_connect: operation.kube_connect.clone(),
        };
        if operation.kind == OperationKind::Tls {
            let certificate = record
                .public_certificate
                .as_deref()
                .ok_or_else(|| Error::internal("TLS issuance certificate is missing"))?;
            let der = pem_to_der(certificate)?;
            let fingerprint = digest(&der);
            let expires = operation
                .expires
                .ok_or_else(|| Error::internal("TLS issuance deadline is missing"))?;
            let credential_id = operation
                .credential_id
                .clone()
                .ok_or_else(|| Error::internal("TLS credential id is missing"))?;
            let origin = CredentialOriginRecord {
                fingerprint: fingerprint.clone(),
                subject: operation.resource.clone(),
                operation_id: operation.id.clone(),
                credential_id,
                expires,
                release_ref: release_ref.clone(),
            };
            writes.push(Mutation::Put(Item::new(
                origin_key(&fingerprint),
                serde_json::to_vec(&origin)
                    .map_err(|_| Error::internal("TLS provenance index encode"))?,
            )));
        }
        writes.push(Mutation::Put(Item::new(
            &operation.key,
            serde_json::to_vec(&record)
                .map_err(|_| Error::internal("CA completed operation encode"))?,
        )));
        let mut checks = operation.checks.clone();
        checks.push(Condition::Revision {
            key: operation.key.clone(),
            revision: started.revision.clone(),
        });
        let receipt = started
            .continuity
            .guard(self.audit.commit(
                AuditIntent::new(event, release_checks, operation.expires),
                Batch {
                    operation_id: format!("{}:outcome", operation.id),
                    checks,
                    writes,
                },
            ))
            .await?;
        self.verify(&release_ref, &receipt.committed_revision)
            .await?;
        Ok(receipt)
    }
}
fn credential_serial(operation_id: &str) -> u64 {
    let bytes = ring::digest::digest(&ring::digest::SHA256, operation_id.as_bytes());
    let mut serial = [0u8; 8];
    serial.copy_from_slice(&bytes.as_ref()[..8]);
    u64::from_be_bytes(serial).max(1)
}
fn credential_serial_bytes(operation_id: &str) -> [u8; 20] {
    let digest = ring::digest::digest(&ring::digest::SHA256, operation_id.as_bytes());
    let mut serial = [0u8; 20];
    serial.copy_from_slice(&digest.as_ref()[..20]);
    serial[0] = (serial[0] & 0x7f) | 1;
    serial
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn request_hash(value: &impl Serialize) -> Result<String> {
    struct Writer(ring::digest::Context);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Writer(ring::digest::Context::new(&ring::digest::SHA256));
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| Error::internal("CA request fingerprint"))?;
    Ok(hex::encode(writer.0.finish().as_ref()))
}

fn issuance_deadline(ttl: Duration, ceiling: Option<SystemTime>) -> Result<SystemTime> {
    let now = SystemTime::now();
    let ttl_deadline = now
        .checked_add(ttl)
        .filter(|deadline| *deadline > now)
        .ok_or_else(|| Error::bad_parameter("issuance TTL must be positive and representable"))?;
    if let Some(expiry) = ceiling {
        if expiry <= now {
            return Err(Error::access_denied("issuance authorization expired"));
        }
        Ok(std::cmp::min(ttl_deadline, expiry))
    } else {
        Ok(ttl_deadline)
    }
}

fn expiry_secs(expires: SystemTime) -> Result<u64> {
    expires
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::internal("issuance deadline precedes epoch"))
}

// RFC 9881: id-ml-dsa-87 (2.16.840.1.101.3.4.3.19), with absent parameters.
const ML_DSA_87_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x03\x13";

fn is_mldsa87(id: &x509_parser::x509::AlgorithmIdentifier<'_>) -> bool {
    id.algorithm.as_bytes() == ML_DSA_87_OID && id.parameters.is_none()
}

enum VerifiedPublicKey {
    Classical(rcgen::PublicKey),
    Mldsa(Vec<u8>),
}

impl rcgen::PublicKeyData for VerifiedPublicKey {
    fn der_bytes(&self) -> &[u8] {
        match self {
            Self::Classical(key) => key.der_bytes(),
            Self::Mldsa(key) => key,
        }
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::Classical(key) => rcgen::PublicKeyData::algorithm(key),
            Self::Mldsa(_) => &rcgen::PKCS_ML_DSA_87,
        }
    }
}

/// rcgen's CSR parser verifies classical signatures but does not recognize ML-DSA.
/// Only the proven public key is retained; identity and extensions belong to the issuer.
fn verified_csr_key(pem: &str) -> Result<VerifiedPublicKey> {
    use x509_parser::prelude::FromDer;
    let (remaining, envelope) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| Error::bad_parameter("invalid TLS signing CSR"))?;
    if envelope.label != "CERTIFICATE REQUEST"
        || !remaining.iter().all(u8::is_ascii_whitespace)
    {
        return Err(Error::bad_parameter("invalid TLS signing CSR"));
    }
    let (remaining, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(
        &envelope.contents,
    )
    .map_err(|_| Error::bad_parameter("invalid TLS signing CSR"))?;
    if !remaining.is_empty() {
        return Err(Error::bad_parameter("invalid TLS signing CSR trailing data"));
    }
    if csr.signature_algorithm.algorithm.as_bytes() != ML_DSA_87_OID {
        let request = rcgen::CertificateSigningRequestParams::from_der(&envelope.contents.into())
            .map_err(|e| Error::bad_parameter(format!("invalid TLS signing CSR: {e}")))?;
        return Ok(VerifiedPublicKey::Classical(request.public_key));
    }
    let spki = &csr.certification_request_info.subject_pki;
    if !is_mldsa87(&spki.algorithm)
        || !is_mldsa87(&csr.signature_algorithm)
        || spki.subject_public_key.unused_bits != 0
        || csr.signature_value.unused_bits != 0
    {
        return Err(Error::bad_parameter("CSR algorithm parameters mismatch"));
    }
    use aws_lc_rs::signature::VerificationAlgorithm;
    aws_lc_rs::signature::ML_DSA_87
        .verify_sig(
            spki.subject_public_key.data.as_ref(),
            csr.certification_request_info.raw,
            csr.signature_value.data.as_ref(),
        )
        .map_err(|_| Error::access_denied("invalid ML-DSA CSR signature"))?;
    Ok(VerifiedPublicKey::Mldsa(spki.subject_public_key.data.to_vec()))
}

/// Prove possession of the enrollment key before reserving a pod instance. No
/// CSR subject, requested extension, or caller-supplied identity is trusted.
pub fn workload_csr_fingerprint(csr_pem: &str) -> Result<String> {
    match verified_csr_key(csr_pem)? {
        VerifiedPublicKey::Mldsa(key) => Ok(digest(&key)),
        VerifiedPublicKey::Classical(_) => Err(Error::bad_parameter(
            "workload enrollment requires an ML-DSA-87 CSR",
        )),
    }
}

// rcgen generates ML-DSA PKCS#8 keys but cannot reload them. Delegate both parsing
// and signing to AWS-LC when issuing from a sealed authority.
struct MldsaSigningKey {
    inner: aws_lc_rs::signature::PqdsaKeyPair,
}

impl rcgen::PublicKeyData for MldsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        use aws_lc_rs::signature::KeyPair as _;
        self.inner.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

impl rcgen::SigningKey for MldsaSigningKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; aws_lc_rs::signature::ML_DSA_87_SIGNING.signature_len()];
        let size = self
            .inner
            .sign(msg, &mut signature)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        signature.truncate(size);
        Ok(signature)
    }
}

fn load_mldsa_key(pem: &str) -> Result<MldsaSigningKey> {
    let (_, envelope) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| Error::internal("invalid ML-DSA key PEM"))?;
    if envelope.label != "PRIVATE KEY" {
        return Err(Error::internal("invalid ML-DSA private key label"));
    }
    let inner = aws_lc_rs::signature::PqdsaKeyPair::from_pkcs8(
        &aws_lc_rs::signature::ML_DSA_87_SIGNING,
        &envelope.contents,
    )
    .map_err(|_| Error::internal("invalid ML-DSA private key"))?;
    Ok(MldsaSigningKey { inner })
}

fn oid_vec(s: &str) -> Result<Vec<u64>> {
    s.split('.')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|error| Error::internal(format!("invalid certificate OID {s}: {error}")))
        })
        .collect()
}

fn generate_tls_ca(cluster: &str, enc: &Encryptor) -> Result<TlsCa> {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        PKCS_ML_DSA_87,
    };
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87)
        .map_err(|e| Error::internal(format!("ca keygen: {e}")))?;
    let mut params = CertificateParams::new(Vec::new())
        .map_err(|e| Error::internal(format!("ca params: {e}")))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("pathwarden {cluster} TLS CA"));
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
    let cert = params
        .self_signed(&key)
        .map_err(|e| Error::internal(format!("ca self-sign: {e}")))?;
    Ok(TlsCa {
        cert_pem: cert.pem(),
        key_sealed: enc.seal(key.serialize_pem().as_bytes())?,
    })
}

fn key_id(public_key: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, public_key);
    hex::encode(&digest.as_ref()[..8])
}

fn generate_jwt_ca(enc: &Encryptor) -> Result<JwtCa> {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Error::internal(format!("jwt keygen: {e}")))?;
    let public_pem = key.public_key_pem();
    let kid = key_id(public_pem.as_bytes());
    Ok(JwtCa {
        kid,
        public_pem,
        private_sealed: enc.seal(key.serialize_pem().as_bytes())?,
    })
}

fn generate_ssh_ca(enc: &Encryptor) -> Result<SshCa> {
    use ssh_key::{Algorithm, PrivateKey};
    let mut rng = rand::rng();
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
        .map_err(|e| Error::internal(format!("ssh ca keygen: {e}")))?;
    let public_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| Error::internal(format!("ssh ca pub encode: {e}")))?;
    let private_openssh = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| Error::internal(format!("ssh ca priv encode: {e}")))?;
    Ok(SshCa {
        private_sealed: enc.seal(private_openssh.as_bytes())?,
        public_openssh,
    })
}
fn generate_recovery_ca(enc: &Encryptor, release_ref: ReleaseRef) -> Result<RecoveryCa> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ML_DSA_87};
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87)
        .map_err(|e| Error::internal(format!("recovery keygen: {e}")))?;
    let mut params = CertificateParams::new(Vec::new())
        .map_err(|e| Error::internal(format!("recovery params: {e}")))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cert = params
        .self_signed(&key)
        .map_err(|e| Error::internal(format!("recovery self-sign: {e}")))?;
    Ok(RecoveryCa {
        cert_pem: cert.pem(),
        key_sealed: enc.seal(key.serialize_pem().as_bytes())?,
        release_ref,
    })
}

const RECOVERY_KEY: &str = "/ca/recovery";

async fn load_or_create_recovery(state: &AuthorityStore, enc: &Encryptor) -> Result<RecoveryCa> {
    match state.backend.get(RECOVERY_KEY).await {
        Ok(item) => {
            let recovery: RecoveryCa = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid sealed recovery CA"))?;
            state.verify(&recovery.release_ref, &item.revision).await?;
            enc.open(&recovery.key_sealed)?;
            Ok(recovery)
        }
        Err(Error::NotFound(_)) => {
            let (genesis, _) = state.genesis().await?;
            // Reusing the genesis claim denies regeneration if enrolled material disappears.
            let id = format!("{}:recovery", genesis.tls);
            let started = state
                .begin(OperationRequest {
                    kind: OperationKind::Internal,
                    credential_id: None,
                    id: &id,
                    action: "ca.recovery.genesis",
                    actor: "system:ca-genesis",
                    resource: RECOVERY_KEY,
                    arguments: &state.cluster,
                    checks: vec![Condition::Absent {
                        key: RECOVERY_KEY.into(),
                    }],
                    expires: None,
                    kube_connect: None,
                })
                .await?;
            let recovery =
                generate_recovery_ca(enc, started.operation.outcome_event().release_ref())?;
            let value =
                serde_json::to_vec(&recovery).map_err(|_| Error::internal("recovery CA encode"))?;
            let hash = digest(&value);
            state
                .finish(
                    &started,
                    vec![Mutation::Put(Item::new(RECOVERY_KEY, value))],
                    &hash,
                    None,
                )
                .await?;
            Ok(recovery)
        }
        Err(error) => Err(error),
    }
}
impl CertAuthority {
    async fn issue_tls_with_csr(
        &self,
        mut req: TlsCertReq,
        csr_pem: Option<&str>,
        spend: Vec<Mutation>,
        kube_connect: Option<KubeConnectScope>,
    ) -> Result<CertPair> {
        req.checks.extend(
            pw_locks::revocation::subject_conditions(&self.state.backend, &req.username).await?,
        );
        let deadline = issuance_deadline(req.ttl, req.expires)?;
        let csr_public_key = csr_pem.map(verified_csr_key).transpose()?;
        let snapshot = self.state.pin(CA_TLS_KEY, &self.tls).await?;
        self.state.check_signing(&snapshot).await?;
        let serial = credential_serial_bytes(&req.operation_id);
        // Preserve the existing journal fingerprint for non-CSR retries across upgrades.
        #[derive(Serialize)]
        #[serde(untagged)]
        enum Arguments<'a> {
            Generated(&'a TlsCertReq),
            Requested(&'a TlsCertReq, String),
        }
        let arguments = match csr_pem {
            Some(pem) => Arguments::Requested(&req, digest(pem.as_bytes())),
            None => Arguments::Generated(&req),
        };
        let mut checks = req.checks.clone();
        checks.extend(snapshot.checks(CA_TLS_KEY));
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Tls,
                credential_id: Some(hex::encode(serial)),
                id: &req.operation_id,
                action: "cert.issued",
                actor: &req.actor,
                resource: &req.username,
                arguments: &arguments,
                checks,
                expires: Some(deadline),
                kube_connect,
            })
            .await?;
        let ca = snapshot.newest()?;
        let ca_key_pem = String::from_utf8(self.enc.open(&ca.key_sealed)?)
            .map_err(|e| Error::internal(format!("ca key utf8: {e}")))?;
        use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, SanType};
        let ca_key = load_mldsa_key(&ca_key_pem)?;
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, &ca_key)
            .map_err(|e| Error::internal(format!("load ca issuer: {e}")))?;

        let mut params = CertificateParams::new(Vec::new())
            .map_err(|e| Error::internal(format!("leaf params: {e}")))?;
        // Bind the leaf to its issuer's subject key identifier (RFC 5280 §4.2.1.1).
        params.use_authority_key_identifier_extension = true;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, req.username.clone());
        // StreetAddress (OID 2.5.4.9) carries the cluster name; rcgen has no named variant for it.
        dn.push(DnType::CustomDnType(vec![2, 5, 4, 9]), req.cluster.clone());
        if let Some(first) = req.roles.first() {
            dn.push(DnType::OrganizationName, first.clone());
        }
        params.distinguished_name = dn;
        params.subject_alt_names.push(SanType::DnsName(
            req.username
                .clone()
                .try_into()
                .map_err(|e| Error::bad_parameter(format!("username not a valid SAN: {e}")))?,
        ));

        let now = started.operation.created;
        let not_before = now
            .checked_sub(Duration::from_secs(60))
            .ok_or_else(|| Error::internal("certificate clock range"))?;
        let not_after = started.deadline()?;
        params.not_before = offset_dt(not_before)?;
        params.not_after = offset_dt(not_after)?;

        // Authoritative roles + traits + flags as custom extensions.
        let roles_json = serde_json::to_vec(&req.roles)
            .map_err(|e| Error::internal(format!("roles json: {e}")))?;
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_ROLES)?,
                roles_json,
            ));
        let traits_json = serde_json::to_vec(&req.traits)
            .map_err(|e| Error::internal(format!("traits json: {e}")))?;
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_TRAITS)?,
                traits_json,
            ));
        if req.renewable {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_RENEWABLE)?,
                    vec![1u8],
                ));
        }
        if let Some(bot) = &req.bot_name {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_BOT_NAME)?,
                    bot.as_bytes().to_vec(),
                ));
        }
        if let Some(ip) = &req.pinned_ip {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_PINNED_IP)?,
                    ip.to_string().into_bytes(),
                ));
        }
        if let Some(route) = &req.route_to_app {
            let route_json = serde_json::to_vec(route)
                .map_err(|e| Error::internal(format!("route json: {e}")))?;
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_ROUTE_TO_APP)?,
                    route_json,
                ));
        }
        if let Some(route) = &req.route_to_database {
            let route_json = serde_json::to_vec(route)
                .map_err(|e| Error::internal(format!("database route json: {e}")))?;
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_ROUTE_TO_DATABASE)?,
                    route_json,
                ));
        }
        if let Some(cluster) = &req.route_to_cluster {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_ROUTE_TO_CLUSTER)?,
                    cluster.as_bytes().to_vec(),
                ));
        }
        // Bot-instance id + generation counter for renewable bot certs (Req 1.1); absent otherwise (1.7).
        if let Some(instance) = &req.bot_instance {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_BOT_INSTANCE)?,
                    instance.as_bytes().to_vec(),
                ));
        }
        if let Some(generation) = req.generation {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_GENERATION)?,
                    generation.to_string().into_bytes(),
                ));
        }
        if req.mfa_verified {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_MFA_VERIFIED)?,
                    vec![1u8],
                ));
        }
        // Admission scopes share epoch predicates. Encode their conjunction once:
        // copying duplicates into descendants amplifies the certificate each renewal.
        let mut subject_authority = Vec::new();
        for condition in req
            .checks
            .iter()
            .filter(|condition| pw_locks::revocation::subject_epoch_condition(condition).is_some())
        {
            if !subject_authority.contains(&condition) {
                subject_authority.push(condition);
            }
        }
        if let Some(binding) = &req.host_binding {
            binding.validate(&req.username)?;
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_HOST_BINDING)?,
                    serde_json::to_vec(binding)
                        .map_err(|_| Error::internal("host binding extension encode"))?,
                ));
        }
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_SUBJECT_AUTHORITY)?,
                serde_json::to_vec(&subject_authority)
                    .map_err(|_| Error::internal("account authority extension encode"))?,
            ));
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let (cert_pem, leaf_key) = match csr_public_key {
            Some(public_key) => {
                let certificate = params
                    .signed_by(&public_key, &issuer)
                    .map_err(|e| Error::internal(format!("sign CSR leaf: {e}")))?;
                (certificate.pem(), None)
            }
            None => {
                let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
                    .map_err(|e| Error::internal(format!("leaf keygen: {e}")))?;
                let certificate = params
                    .signed_by(&key, &issuer)
                    .map_err(|e| Error::internal(format!("sign leaf: {e}")))?;
                (certificate.pem(), Some(key))
            }
        };
        self.state
            .finish(
                &started,
                spend,
                &digest(cert_pem.as_bytes()),
                Some(cert_pem.clone()),
            )
            .await?;
        let outcome = started.operation.outcome_event().release_ref();
        self.state.check_signing(&snapshot).await?;
        Ok(CertPair {
            cert_pem,
            key_pem: leaf_key.map(|key| key.serialize_pem()).unwrap_or_default(),
            release_ref: outcome,
        })
    }
}
#[async_trait]
impl Issuer for CertAuthority {
    async fn issue_tls(&self, req: TlsCertReq) -> Result<CertPair> {
        self.issue_tls_with_csr(req, None, Vec::new(), None).await
    }

    async fn issue_tls_csr(&self, req: TlsCertReq, csr_pem: &str) -> Result<CertPair> {
        self.issue_tls_with_csr(req, Some(csr_pem), Vec::new(), None).await
    }

    async fn issue_ssh_user(&self, mut req: SshUserReq) -> Result<CertPair> {
        req.checks.extend(
            pw_locks::revocation::subject_conditions(&self.state.backend, &req.username).await?,
        );
        let deadline = issuance_deadline(req.ttl, req.expires)?;
        let snapshot = self.state.pin(CA_SSH_KEY, &self.ssh).await?;
        self.state.check_signing(&snapshot).await?;
        let serial = credential_serial(&req.operation_id);
        let mut checks = req.checks.clone();
        checks.extend(snapshot.checks(CA_SSH_KEY));
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Ssh,
                credential_id: Some(serial.to_string()),
                resource: &req.username,
                arguments: &req,
                id: &req.operation_id,
                action: "cert.issued",
                actor: &req.actor,
                checks,
                expires: Some(deadline),
                kube_connect: None,
            })
            .await?;
        let (cert_pem, key_pem) = self.issue_ssh(
            snapshot.newest()?,
            SshSubject {
                cert_type: ssh_key::certificate::CertType::User,
                key_id: &req.username,
                principals: &req.principals,
            },
            started.deadline()?,
            started.operation.created,
            serial,
            Some(&req.checks),
        )?;
        self.state
            .finish(
                &started,
                Vec::new(),
                &digest(cert_pem.as_bytes()),
                Some(cert_pem.clone()),
            )
            .await?;
        let release_ref = started.operation.outcome_event().release_ref();
        self.state.check_signing(&snapshot).await?;
        Ok(CertPair {
            cert_pem,
            key_pem,
            release_ref,
        })
    }

    async fn issue_ssh_host(&self, mut req: SshHostReq) -> Result<CertPair> {
        req.checks.extend(
            pw_locks::revocation::subject_conditions(&self.state.backend, &req.node_name).await?,
        );
        let deadline = issuance_deadline(req.ttl, req.expires)?;
        let snapshot = self.state.pin(CA_SSH_KEY, &self.ssh).await?;
        self.state.check_signing(&snapshot).await?;
        let serial = credential_serial(&req.operation_id);
        let mut checks = req.checks.clone();
        checks.extend(snapshot.checks(CA_SSH_KEY));
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Ssh,
                credential_id: Some(serial.to_string()),
                resource: &req.node_name,
                arguments: &req,
                id: &req.operation_id,
                action: "cert.issued",
                actor: &req.actor,
                checks,
                expires: Some(deadline),
                kube_connect: None,
            })
            .await?;
        let (cert_pem, key_pem) = self.issue_ssh(
            snapshot.newest()?,
            SshSubject {
                cert_type: ssh_key::certificate::CertType::Host,
                key_id: &req.node_name,
                principals: &req.principals,
            },
            started.deadline()?,
            started.operation.created,
            serial,
            None,
        )?;
        self.state
            .finish(
                &started,
                Vec::new(),
                &digest(cert_pem.as_bytes()),
                Some(cert_pem.clone()),
            )
            .await?;
        let release_ref = started.operation.outcome_event().release_ref();
        self.state.check_signing(&snapshot).await?;
        Ok(CertPair {
            cert_pem,
            key_pem,
            release_ref,
        })
    }

    async fn issue_jwt_app(&self, mut req: JwtAppReq) -> Result<(String, SystemTime)> {
        req.checks.extend(
            pw_locks::revocation::subject_conditions(&self.state.backend, &req.username).await?,
        );
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let deadline = issuance_deadline(req.ttl, req.expires)?;
        let snapshot = self.state.pin(CA_JWT_KEY, &self.jwt).await?;
        self.state.check_signing(&snapshot).await?;
        let credential_id = digest(req.operation_id.as_bytes());
        let mut checks = req.checks.clone();
        checks.extend(snapshot.checks(CA_JWT_KEY));
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Jwt,
                credential_id: Some(credential_id.clone()),
                resource: &req.username,
                arguments: &req,
                id: &req.operation_id,
                action: "cert.issued",
                actor: &req.actor,
                checks,
                expires: Some(deadline),
                kube_connect: None,
            })
            .await?;
        let ca = snapshot.newest()?;
        let key_pem = String::from_utf8(self.enc.open(&ca.private_sealed)?)
            .map_err(|e| Error::internal(format!("jwt key utf8: {e}")))?;
        let enc_key = EncodingKey::from_ec_pem(key_pem.as_bytes())
            .map_err(|e| Error::internal(format!("jwt enc key: {e}")))?;
        let iat = expiry_secs(started.operation.created)?;
        let exp = expiry_secs(started.deadline()?)?;
        if exp <= iat {
            return Err(Error::access_denied("JWT issuance deadline elapsed"));
        }
        let claims = AppJwtClaims {
            sub: req.username,
            roles: req.roles,
            traits: req.traits,
            app_name: req.app_name,
            session_id: req.session_id,
            iss: self.state.cluster.clone(),
            aud: req.audience,
            iat,
            exp,
            jti: credential_id,
        };
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(ca.kid.clone());
        let token = encode(&header, &claims, &enc_key)
            .map_err(|e| Error::internal(format!("jwt encode: {e}")))?;
        self.state
            .finish(&started, Vec::new(), &digest(token.as_bytes()), None)
            .await?;
        self.state.check_signing(&snapshot).await?;
        Ok((token, SystemTime::UNIX_EPOCH + Duration::from_secs(exp)))
    }
    async fn issue_tls_admitted(&self, req: TlsCertReq, spend: TlsAdmission) -> Result<CertPair> {
        if spend.operation_id != req.operation_id
            || spend.actor != req.actor
            || spend.request_digest != canonical_digest(&req)?
        {
            return Err(Error::access_denied("TLS admission does not match request"));
        }
        self.issue_tls_with_csr(req, None, vec![spend.mutation], spend.kube_connect).await
    }

    async fn operation_status(&self, operation_id: &str, actor: &str) -> Result<CaOperationStatus> {
        let key = format!("/ca/operations/{}", digest(operation_id.as_bytes()));
        let item = self.state.backend.get(&key).await?;
        let record: OperationRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid CA operation record"))?;
        if record.release_ref.operation_id != operation_id || record.actor != actor {
            return Err(Error::access_denied(
                "CA operation status is not authorized",
            ));
        }
        if record.accepted {
            self.state
                .verify(&record.release_ref, &item.revision)
                .await?;
        } else if !matches!(
            record.phase,
            CaOperationState::Pending | CaOperationState::EffectStarted
        ) {
            return Err(Error::access_denied(
                "terminal CA operation has no accepted receipt",
            ));
        }
        let state = record.phase;
        let mut release_checks = record.checks;
        release_checks.push(Condition::Revision {
            key: key.clone(),
            revision: item.revision.clone(),
        });
        Ok(CaOperationStatus {
            operation_id: operation_id.into(),
            actor: record.actor,
            request_hash: record.request_hash,
            state,
            credential_id: record.credential_id,
            expires: record.expires,
            result_hash: record.result_hash,
            public_certificate: record.public_certificate,
            release_ref: record.accepted.then_some(record.release_ref),
            release_checks,
        })
    }

    async fn ca_certs(&self, t: CaType) -> Result<Vec<String>> {
        Ok(self.trust_view(t).await?.into_signed().public_keys)
    }

    async fn rotate(
        &self,
        t: CaType,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        match t {
            CaType::Tls => {
                self.rotate_class(
                    CA_TLS_KEY,
                    &self.tls,
                    operation_id,
                    actor,
                    checks.clone(),
                    || generate_tls_ca(&self.state.cluster, &self.enc),
                )
                .await
            }
            CaType::Jwt => {
                self.rotate_class(
                    CA_JWT_KEY,
                    &self.jwt,
                    operation_id,
                    actor,
                    checks.clone(),
                    || generate_jwt_ca(&self.enc),
                )
                .await
            }
            CaType::Ssh => {
                self.rotate_class(CA_SSH_KEY, &self.ssh, operation_id, actor, checks, || {
                    generate_ssh_ca(&self.enc)
                })
                .await
            }
        }
    }
    async fn jwt_signer(&self) -> Result<JwtSigner> {
        let trust = self.trust_view(CaType::Jwt).await?;
        let snapshot = self.state.pin(CA_JWT_KEY, &self.jwt).await?;
        if snapshot.revision != trust.as_signed().authority_revision {
            return Err(Error::unavailable(
                "JWT authority changed during snapshot acquisition",
            ));
        }
        Ok(JwtSigner {
            state: self.state.clone(),
            enc: self.enc.clone(),
            snapshot,
            continuity: self.state.status.lease()?,
            trust,
        })
    }
    async fn trust_view(&self, t: CaType) -> Result<TrustView> {
        CertAuthority::trust_view(self, t).await
    }
    async fn rotation_status(&self, t: CaType) -> Result<RotationStatus> {
        CertAuthority::rotation_status(self, t).await
    }
    async fn reconcile_rotations(&self) -> Result<()> {
        CertAuthority::reconcile_rotations(self).await
    }
    async fn acknowledge_trust(
        &self,
        view: SignedTrustView,
        consumer_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        CertAuthority::acknowledge_trust(self, view, consumer_id, actor, checks).await
    }
    async fn recovery_anchor(&self) -> Result<String> {
        CertAuthority::recovery_anchor(self).await
    }
    async fn issue_recovery_tls(&self, req: RecoveryTlsReq) -> Result<CertPair> {
        CertAuthority::issue_recovery_tls(self, req).await
    }
}
impl CertAuthority {
    fn issue_ssh(
        &self,
        ca: &SshCa,
        subject: SshSubject<'_>,
        expires: SystemTime,
        created: SystemTime,
        serial: u64,
        authority: Option<&[Condition]>,
    ) -> Result<(String, String)> {
        use ssh_key::certificate::Builder;
        use ssh_key::{Algorithm, PrivateKey};

        let ca_key_openssh = String::from_utf8(self.enc.open(&ca.private_sealed)?)
            .map_err(|e| Error::internal(format!("ssh ca utf8: {e}")))?;
        let ca_key = PrivateKey::from_openssh(&ca_key_openssh)
            .map_err(|e| Error::internal(format!("load ssh ca: {e}")))?;

        let valid_after = expiry_secs(created)?;
        let valid_before = expiry_secs(expires)?;
        if valid_before <= valid_after {
            return Err(Error::access_denied("SSH issuance deadline elapsed"));
        }
        let mut rng = rand::rng();
        let subject_key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|e| Error::internal(format!("ssh subject keygen: {e}")))?;
        let mut builder = Builder::new_with_random_nonce(
            &mut rng,
            subject_key.public_key(),
            valid_after,
            valid_before,
        )
        .map_err(|e| Error::internal(format!("ssh builder: {e}")))?;
        builder
            .serial(serial)
            .map_err(|e| Error::internal(format!("ssh cert serial: {e}")))?;
        builder
            .cert_type(subject.cert_type)
            .map_err(|e| Error::internal(format!("ssh cert type: {e}")))?;
        builder
            .key_id(subject.key_id)
            .map_err(|e| Error::internal(format!("ssh key id: {e}")))?;
        for p in subject.principals {
            builder
                .valid_principal(p)
                .map_err(|e| Error::internal(format!("ssh principal: {e}")))?;
        }
        if let Some(checks) = authority {
            builder
                .extension(
                    pw_identity::ssh::AUTHORITY_EXTENSION,
                    serde_json::to_string(checks).map_err(|error| {
                        Error::internal(format!("SSH authority encoding: {error}"))
                    })?,
                )
                .map_err(|error| Error::internal(format!("SSH authority extension: {error}")))?;
        }
        let cert = builder
            .sign(&ca_key)
            .map_err(|e| Error::internal(format!("ssh sign: {e}")))?;
        let cert_openssh = cert
            .to_openssh()
            .map_err(|e| Error::internal(format!("ssh cert encode: {e}")))?;
        let key_openssh = subject_key
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|e| Error::internal(format!("ssh key encode: {e}")))?
            .to_string();
        Ok((cert_openssh, key_openssh))
    }
}

fn offset_dt(t: SystemTime) -> Result<time::OffsetDateTime> {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::internal("time before epoch"))?
        .as_secs() as i64;
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|e| Error::internal(format!("offset datetime: {e}")))
}

/// Decode the DER of the first certificate in a PEM string (helper for callers/tests).
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let mut in_der = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        if line.starts_with("-----BEGIN") {
            in_der = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_der {
            b64.push_str(line.trim());
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| Error::bad_parameter(format!("pem base64: {e}")))
}

/// Convenience for callers building an [`Identity`] from a TLS request's principal fields.
pub fn identity_of(req: &TlsCertReq) -> Identity {
    Identity {
        username: req.username.clone(),
        roles: req.roles.clone(),
        traits: req.traits.clone(),
        mfa_verified: req.mfa_verified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_identity::parse_cert_der;
    use pw_test_support::{required, TestResult};
    use std::collections::BTreeMap;

    async fn ca() -> TestResult<CertAuthority> {
        let backend = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        Ok(CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"unit-test-key")?,
            backend,
            audit,
        )
        .await?)
    }

    fn sample_traits() -> Traits {
        let mut t: BTreeMap<String, Vec<String>> = BTreeMap::new();
        t.insert("logins".into(), vec!["alice".into(), "root".into()]);
        t.insert("env".into(), vec!["prod".into()]);
        t
    }

    #[tokio::test]
    async fn tls_roundtrips_every_oid() -> TestResult {
        let ca = ca().await?;
        let route = RouteToApp {
            name: "web".into(),
            session_id: "sess-1".into(),
            target_port: 8080,
            cluster: "test-cluster".into(),
        };
        let database_route = RouteToDatabase {
            resource: "payments".into(),
            protocol: "postgresql".into(),
            session_id: "db-sess-1".into(),
        };
        let req = TlsCertReq {
            operation_id: "tls-1".into(),
            actor: "test".into(),
            username: "alice".into(),
            roles: vec!["viewer".into(), "dev".into()],
            traits: sample_traits(),
            cluster: "test-cluster".into(),
            ttl: Duration::from_secs(3600),
            expires: None,
            renewable: true,
            bot_name: Some("bot-7".into()),
            pinned_ip: Some("10.0.0.5".parse()?),
            route_to_app: Some(route.clone()),
            route_to_cluster: Some("leaf-east".into()),
            bot_instance: Some("inst-abc".into()),
            generation: Some(7),
            mfa_verified: false,
            host_binding: None,
            route_to_database: Some(database_route.clone()),
            checks: Vec::new(),
        };
        let pair = ca.issue_tls(req).await?;
        let der = pem_to_der(&pair.cert_pem)?;
        let parsed = parse_cert_der(&der)?;

        assert_eq!(parsed.identity.username, "alice");
        assert_eq!(parsed.identity.roles, vec!["viewer", "dev"]);
        assert_eq!(parsed.cluster, "test-cluster");
        assert_eq!(parsed.identity.traits, sample_traits());
        assert!(parsed.renewable);
        assert_eq!(parsed.bot_name.as_deref(), Some("bot-7"));
        assert_eq!(parsed.pinned_ip, Some("10.0.0.5".parse()?));
        assert_eq!(parsed.route_to_app, Some(route));
        assert_eq!(parsed.route_to_database, Some(database_route));
        assert_eq!(parsed.route_to_cluster.as_deref(), Some("leaf-east"));
        assert_eq!(parsed.bot_instance.as_deref(), Some("inst-abc"));
        assert_eq!(parsed.generation, Some(7));
        // This req did not set mfa_verified, so the marker must be absent.
        assert!(!parsed.identity.mfa_verified);
        Ok(())
    }

    #[tokio::test]
    async fn mfa_verified_flag_stamps_and_omits_the_marker() -> TestResult {
        let ca = ca().await?;
        let mut req = tls_req("alice");
        req.mfa_verified = true;
        let pair = ca.issue_tls(req).await?;
        let parsed = parse_cert_der(&pem_to_der(&pair.cert_pem)?)?;
        assert!(parsed.identity.mfa_verified, "flag set -> marker present");
        let pair = ca.issue_tls(tls_req("bob")).await?;
        let parsed = parse_cert_der(&pem_to_der(&pair.cert_pem)?)?;
        assert!(!parsed.identity.mfa_verified, "flag unset -> no marker");
        Ok(())
    }

    #[tokio::test]
    async fn non_renewable_cert_has_no_renewable_flag() -> TestResult {
        let ca = ca().await?;
        let req = TlsCertReq {
            operation_id: "tls-2".into(),
            actor: "test".into(),
            username: "bob".into(),
            roles: vec!["viewer".into()],
            traits: Traits::new(),
            cluster: "c".into(),
            ttl: Duration::from_secs(600),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            host_binding: None,
            route_to_database: None,
            checks: Vec::new(),
        };
        let pair = ca.issue_tls(req).await?;
        let parsed = parse_cert_der(&pem_to_der(&pair.cert_pem)?)?;
        assert!(!parsed.renewable);
        assert_eq!(parsed.bot_name, None);
        // A non-renewable cert embeds neither the instance nor the generation OID (Req 1.7).
        assert_eq!(parsed.bot_instance, None);
        assert_eq!(parsed.generation, None);
        Ok(())
    }

    #[tokio::test]
    async fn prepared_tls_key_cannot_sign_or_enter_live_trust() -> TestResult {
        let ca = ca().await?;
        let before = ca.ca_certs(CaType::Tls).await?;
        ca.rotate(CaType::Tls, "test-rotation", "test", Vec::new())
            .await?;
        let prepared = ca.trust_view(CaType::Tls).await?;
        assert_eq!(prepared.public_keys(), before);
        let staged = &prepared.as_signed().prepared_public_keys;
        let issued = ca.issue_tls(tls_req("prepared")).await?;
        let der = pem_to_der(&issued.cert_pem)?;
        pw_identity::TransportContext::from_verified_der(&der, &before, None)?;
        assert!(pw_identity::TransportContext::from_verified_der(&der, staged, None).is_err());
        ca.commit_rotation(CaType::Tls, "test-rotation", "test", Vec::new())
            .await?;
        let committed = ca.trust_view(CaType::Tls).await?;
        prepared
            .as_signed()
            .check_replacement(committed.as_signed())?;
        assert_eq!(committed.public_keys().first(), staged.first());
        pw_identity::TransportContext::from_verified_der(&der, committed.public_keys(), None)?;
        let issued = ca.issue_tls(tls_req("committed")).await?;
        let der = pem_to_der(&issued.cert_pem)?;
        pw_identity::TransportContext::from_verified_der(&der, staged, None)?;
        assert!(pw_identity::TransportContext::from_verified_der(&der, &before, None).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn held_trust_expiry_is_terminal_without_rejecting_delayed_callers() -> TestResult {
        let ca = ca().await?;
        let view = ca.trust_view(CaType::Tls).await?;
        let held = view.clone();
        let earlier = SystemTime::now();
        view.check(SystemTime::now())?;
        held.check(earlier)?;
        let future = earlier
            .checked_add(Duration::from_secs(1))
            .ok_or("clock range")?;
        view.check(future)?;
        held.check(future)?;
        held.check(earlier)?;
        assert!(held.check(view.valid_until()).is_err());
        assert!(view.check(earlier).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn consumer_barrier_requires_each_current_phase_acknowledgement() -> TestResult {
        let ca = ca().await?;
        let (first, second) = tokio::join!(ca.trust_view(CaType::Tls), ca.trust_view(CaType::Tls));
        let (first, second) = (first?, second?);
        let (a, b) = tokio::join!(
            ca.acknowledge_trust(first.into_signed(), "one", "test", Vec::new()),
            ca.acknowledge_trust(second.as_signed().clone(), "two", "test", Vec::new()),
        );
        a?;
        b?;
        ca.prepare_rotation(CaType::Tls, "consumer-rotation", "test", Vec::new())
            .await?;
        assert!(ca
            .commit_rotation(CaType::Tls, "consumer-rotation", "test", Vec::new())
            .await
            .is_err());
        let prepared = ca.trust_view(CaType::Tls).await?;
        ca.acknowledge_trust(prepared.as_signed().clone(), "one", "test", Vec::new())
            .await?;
        assert!(ca
            .acknowledge_trust(second.into_signed(), "two", "test", Vec::new())
            .await
            .is_err());
        assert!(ca
            .commit_rotation(CaType::Tls, "consumer-rotation", "test", Vec::new())
            .await
            .is_err());
        ca.acknowledge_trust(prepared.as_signed().clone(), "two", "test", Vec::new())
            .await?;
        ca.commit_rotation(CaType::Tls, "consumer-rotation", "test", Vec::new())
            .await?;
        assert_eq!(
            ca.trust_view(CaType::Tls).await?.phase(),
            RotationPhase::Committed
        );
        assert!(ca
            .acknowledge_trust(prepared.into_signed(), "one", "test", Vec::new())
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn jwt_issues_and_decodes() -> TestResult {
        use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
        let ca = ca().await?;
        let req = JwtAppReq {
            operation_id: "jwt-1".into(),
            actor: "test".into(),
            username: "carol".into(),
            roles: vec!["app".into()],
            traits: Traits::new(),
            app_name: "grafana".into(),
            session_id: "s9".into(),
            audience: "grafana.example.com".into(),
            ttl: Duration::from_secs(3600),
            expires: None,
            checks: Vec::new(),
        };
        let (token, exp) = ca.issue_jwt_app(req).await?;
        assert!(exp > SystemTime::now());

        let pubs = ca.ca_certs(CaType::Jwt).await?;
        let public_key = required(pubs.first(), "JWT CA list is empty")?;
        let key = DecodingKey::from_ec_pem(public_key.as_bytes())?;
        let mut v = Validation::new(Algorithm::ES256);
        v.set_audience(&["grafana.example.com"]);
        let data = decode::<AppJwtClaims>(&token, &key, &v)?;
        assert_eq!(data.claims.sub, "carol");
        assert_eq!(data.claims.app_name, "grafana");
        assert_eq!(data.claims.iss, "test-cluster");
        Ok(())
    }

    #[tokio::test]
    async fn csr_issuance_rejects_invalid_request_and_returns_no_key() -> TestResult {
        let ca = ca().await?;
        let error = ca.issue_tls_csr(tls_req("csr-invalid"), "not-a-csr").await;
        assert!(matches!(error, Err(Error::BadParameter(_))));

        let key = rcgen::KeyPair::generate()?;
        let csr_params = rcgen::CertificateParams::new(vec!["attacker.example".into()])?;
        let csr = csr_params.serialize_request(&key)?.pem()?;
        let pair = ca.issue_tls_csr(tls_req("csr-valid"), &csr).await?;
        assert!(pair.key_pem.is_empty());
        let cert_der = pem_to_der(&pair.cert_pem)?;
        let (_, certificate) = x509_parser::parse_x509_certificate(&cert_der)?;
        let names = certificate
            .tbs_certificate
            .subject_alternative_name()?
            .map(|extension| extension.value.general_names.clone())
            .unwrap_or_default();
        assert!(!names.iter().any(|name| {
            matches!(name, x509_parser::extensions::GeneralName::DNSName(value) if *value == "attacker.example")
        }));
        assert_eq!(
            certificate.tbs_certificate.subject_pki.raw,
            rcgen::PublicKeyData::subject_public_key_info(&key).as_slice()
        );
        Ok(())
    }

    #[tokio::test]
    async fn mldsa_enrollment_proves_possession_before_issuance() -> TestResult {
        let authority = ca().await?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
        let request = rcgen::CertificateParams::default().serialize_request(&key)?;
        let pair = authority.issue_tls_csr(tls_req("enrolled"), &request.pem()?).await?;
        let der = pem_to_der(&pair.cert_pem)?;
        let (_, leaf) = x509_parser::parse_x509_certificate(&der)?;
        assert_eq!(leaf.public_key().raw, rcgen::PublicKeyData::subject_public_key_info(&key));
        assert!(is_mldsa87(&leaf.signature_algorithm));
        assert!(pair.key_pem.is_empty());

        let mut forged = request.der().to_vec();
        *forged.last_mut().ok_or("empty CSR")? ^= 1;
        let forged = format!("-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            base64::engine::general_purpose::STANDARD.encode(forged));
        assert!(matches!(authority.issue_tls_csr(tls_req("forged"), &forged).await, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn recovery_signature_binds_view_and_enrolled_anchor() -> TestResult {
        let authority = ca().await?;
        let anchor = authority.recovery_anchor().await?;
        let other = ca().await?.recovery_anchor().await?;
        let mut view = authority.trust_view(CaType::Tls).await?.into_signed();
        let now = SystemTime::now();
        view.clone().verify(&anchor, "test-cluster", CaType::Tls, now)?;
        assert!(view.clone().verify(&other, "test-cluster", CaType::Tls, now).is_err());
        view.operation_id.push('x');
        assert!(view.verify(&anchor, "test-cluster", CaType::Tls, now).is_err());
        Ok(())
    }

    fn tls_req(username: &str) -> TlsCertReq {
        TlsCertReq {
            operation_id: format!("tls-{username}"),
            actor: "test".into(),
            username: username.into(),
            roles: vec!["viewer".into()],
            traits: Traits::new(),
            cluster: "c".into(),
            ttl: Duration::from_secs(3600),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            host_binding: None,
            route_to_database: None,
            checks: Vec::new(),
        }
    }

    #[tokio::test]
    async fn load_or_init_persists_then_reloads_identical_keys() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let ca1 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"persist-key")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )
        .await?;
        let tls1 = ca1.ca_certs(CaType::Tls).await?;
        let ssh1 = ca1.ca_certs(CaType::Ssh).await?;
        let jwt1 = ca1.ca_certs(CaType::Jwt).await?;
        // A cert issued before the "restart".
        let pre = ca1.issue_tls(tls_req("alice")).await?;
        drop(ca1);

        // Reload with the SAME sealing key + backend: every class must come back identical.
        let ca2 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"persist-key")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )
        .await?;
        assert_eq!(ca2.ca_certs(CaType::Tls).await?, tls1, "TLS CA persists");
        assert_eq!(ca2.ca_certs(CaType::Ssh).await?, ssh1, "SSH CA persists");
        assert_eq!(ca2.ca_certs(CaType::Jwt).await?, jwt1, "JWT CA persists");

        // The pre-restart cert chains to the reloaded CA: its issuer CA cert is byte-identical (so
        // the signing key is preserved), and the reloaded CA can still open its sealed key to issue.
        assert!(
            !pre.cert_pem.is_empty(),
            "pre-restart certificate was issued"
        );
        assert!(
            ca2.issue_tls(tls_req("bob")).await.is_ok(),
            "reloaded CA still issues"
        );
        Ok(())
    }

    #[tokio::test]
    async fn load_or_init_changed_sealing_key_is_access_denied() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let ca1 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"key-1")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )
        .await?;
        drop(ca1);
        // A different sealing key must NOT silently regenerate the CA — it must fail closed.
        let err = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"key-2")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )
        .await;
        assert!(
            matches!(err, Err(Error::AccessDenied(_))),
            "changed key denies, not regenerates"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rotation_history_survives_reload() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let ca1 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"k")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )
        .await?;
        ca1.rotate(CaType::Tls, "restart-rotation", "test", Vec::new())
            .await?;
        let before = ca1.ca_certs(CaType::Tls).await?;
        let prepared = ca1.trust_view(CaType::Tls).await?.into_signed();
        drop(ca1);

        let ca2 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"k")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )
        .await?;
        let after = ca2.ca_certs(CaType::Tls).await?;
        assert_eq!(
            after, before,
            "prepared live roots persist without publishing staged keys"
        );
        let restored = ca2.trust_view(CaType::Tls).await?;
        assert_eq!(restored.phase(), RotationPhase::Prepared);
        assert_eq!(
            restored.as_signed().prepared_public_keys,
            prepared.prepared_public_keys
        );
        assert_eq!(restored.overlap_deadline(), prepared.overlap_deadline);
        ca2.commit_rotation(CaType::Tls, "restart-rotation", "test", Vec::new())
            .await?;
        let committed = ca2.trust_view(CaType::Tls).await?;
        assert_eq!(
            committed.public_keys().first(),
            prepared.prepared_public_keys.first()
        );
        Ok(())
    }

    #[tokio::test]
    async fn ssh_user_cert_issues_with_principal() -> TestResult {
        let ca = ca().await?;
        let req = SshUserReq {
            operation_id: "ssh-1".into(),
            actor: "test".into(),
            username: "alice".into(),
            principals: vec!["alice".into(), "root".into()],
            ttl: Duration::from_secs(3600),
            expires: None,
            checks: Vec::new(),
        };
        let pair = ca.issue_ssh_user(req).await?;
        let cert = ssh_key::Certificate::from_openssh(&pair.cert_pem)?;
        assert!(cert.valid_principals().iter().any(|p| p == "alice"));
        assert_eq!(cert.cert_type(), ssh_key::certificate::CertType::User);
        Ok(())
    }
}
