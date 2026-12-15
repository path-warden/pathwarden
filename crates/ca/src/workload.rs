//! Workload signing custody. The cluster CA never signs a workload credential.
//! One audited conditional transaction elects both keys and the public manifest.
use crate::{CertAuthority, Encryptor};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

mod profiles;
#[cfg(test)]
mod tests;

const PIN: &str = "/workload_identity/trust_domain";
const ENABLED: &str = "/workload_identity/enabled";
// Outside the signer subtree: losing that subtree must not silently replace verifier trust.
const BOOTSTRAPPED: &str = "/workload_identity/signer_bootstrap";
const DRAIN_PREFIX: &str = "/workload/control/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    X509,
    Jwt,
}

impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Self::X509 => "x509",
            Self::Jwt => "jwt",
        }
    }
}
pub struct ActiveSigner {
    domain: String,
    purpose: Purpose,
    pkcs8: Vec<u8>,
    jwk: Value,
    not_after: SystemTime,
    backend_revision: String,
    enc: Arc<Encryptor>,
    checks: Vec<Condition>,
}
impl ActiveSigner {
    pub fn revision(&self) -> &str {
        &self.backend_revision
    }
    pub fn authority_conditions(&self) -> &[Condition] {
        &self.checks
    }
    pub fn not_after(&self) -> SystemTime {
        self.not_after
    }
    pub fn encryptor(&self) -> &Encryptor {
        &self.enc
    }
    pub fn public_jwk(&self) -> &Value {
        &self.jwk
    }
}
/// The purpose-specific durable rotation phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadRotationPhase {
    Stable,
    Published,
    Switched,
    Emergency,
}

/// Durable state returned to an operator or Auth readiness monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadRotationStatus {
    pub purpose: Purpose,
    pub phase: WorkloadRotationPhase,
    pub revision: String,
    pub next_revision: Option<String>,
    pub operation_id: String,
    pub generation: u64,
    pub next_generation: Option<u64>,
    pub retire_after: Option<SystemTime>,
    pub fence: u64,
    pub pending_observers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadRotation {
    purpose: Purpose,
    phase: WorkloadRotationPhase,
    revision: String,
    next_revision: Option<String>,
    operation_id: String,
    generation: u64,
    next_generation: Option<u64>,
    retire_after: Option<SystemTime>,
    #[serde(default)]
    previous_jwk: Option<Value>,
    fence: u64,
    distrust_active: bool,
    observers: std::collections::BTreeMap<String, ObserverAck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserverAck {
    revision: String,
    registration_revision: String,
    actor: String,
    valid_until: SystemTime,
    fence: u64,
}

fn rotation_key(domain: &str, purpose: Purpose) -> String {
    format!("/workload/signers/{domain}/{}/rotation", purpose.name())
}
fn next_key(domain: &str, purpose: Purpose) -> String {
    format!("/workload/signers/{domain}/{}/next", purpose.name())
}
fn observer_key(domain: &str, purpose: Purpose, observer: &str) -> String {
    format!(
        "/workload/observers/{domain}/{}/{}",
        purpose.name(),
        observer
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u8,
    domain: String,
    release: ReleaseRef,
    x509_not_after: SystemTime,
    jwt_not_after: SystemTime,
    x509: Value,
    jwt: Value,
}
impl Manifest {
    fn expiry(&self, purpose: Purpose) -> SystemTime {
        match purpose {
            Purpose::X509 => self.x509_not_after,
            Purpose::Jwt => self.jwt_not_after,
        }
    }
}
struct Snapshot {
    public: Manifest,
    x509: Item,
    jwt: Item,
    signing_enabled: bool,
    checks: Vec<Condition>,
}

fn revision(item: &Item) -> Condition {
    Condition::Revision {
        key: item.key.clone(),
        revision: item.revision.clone(),
    }
}
fn inconsistent() -> Error {
    Error::unavailable("workload signer custody is inconsistent")
}
fn workload_key(domain: &str, purpose: Purpose) -> String {
    format!("/workload/signers/{domain}/{}/active", purpose.name())
}
fn manifest_key(domain: &str) -> String {
    format!("/workload/signers/{domain}/manifest")
}
fn drain_key(domain: &str) -> String {
    format!("{DRAIN_PREFIX}{domain}/drain")
}
fn observer_set_key(domain: &str, purpose: Purpose) -> String {
    format!("/workload/observer_sets/{domain}/{}", purpose.name())
}
fn binding(domain: &str, purpose: Purpose, expiry: SystemTime, jwk: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(&("workload-key-v1", domain, purpose, expiry, jwk))
        .map_err(|_| inconsistent())
}

impl CertAuthority {
    async fn workload_pin(&self, domain: &str) -> Result<Item> {
        if !self.state.audit.is_bound_to(self.state.backend.as_ref()) {
            return Err(inconsistent());
        }
        // Only configuration creates the pin, after canonical trust-domain validation.
        // Compare before interpolating a caller's domain into any storage path.
        let pin = self.state.backend.get(PIN).await?;
        if pin.value != domain.as_bytes() || domain.is_empty() || domain.contains('/') {
            return Err(Error::access_denied("not the pinned workload trust domain"));
        }
        Ok(pin)
    }

    fn new_workload_key(
        &self,
        domain: &str,
        purpose: Purpose,
        expiry: SystemTime,
    ) -> Result<(Value, Item)> {
        let (pkcs8, jwk) = profiles::generate(domain, purpose, expiry)?;
        let aad = binding(domain, purpose, expiry, &jwk)?;
        let sealed = self.enc.seal_workload_key(purpose, &aad, &pkcs8)?;
        Ok((jwk, Item::new(workload_key(domain, purpose), sealed)))
    }

    pub async fn init_workload_signers(&self, domain: &str) -> Result<()> {
        let pin = self.workload_pin(domain).await?;
        let bootstrap = self.state.backend.get(ENABLED).await?;
        match bootstrap.value.as_slice() {
            br#""active""# | br#""suspended""# => (),
            br#""pending""# => {
                let expiry = self
                    .state
                    .observe_time()
                    .await?
                    .checked_add(Duration::from_secs(365 * 86400))
                    .ok_or_else(inconsistent)?;
                let (x509, xkey) = self.new_workload_key(domain, Purpose::X509, expiry)?;
                let (jwt, jkey) = self.new_workload_key(domain, Purpose::Jwt, expiry)?;
                let event = AuditEvent::new("workload.signers_initialized").with("domain", domain);
                let operation_id = event.operation_id.clone();
                let manifest = Manifest {
                    schema_version: 2,
                    domain: domain.into(),
                    release: event.release_ref(),
                    x509_not_after: expiry,
                    jwt_not_after: expiry,
                    x509,
                    jwt,
                };
                let bytes = serde_json::to_vec(&manifest).map_err(|_| inconsistent())?;
                let stable_rotation = |purpose: Purpose, sealed: &Item| -> Result<Item> {
                    let revision = crate::digest(&sealed.value);
                    let state = WorkloadRotation {
                        purpose,
                        phase: WorkloadRotationPhase::Stable,
                        revision,
                        next_revision: None,
                        operation_id: "genesis".into(),
                        generation: 1,
                        next_generation: None,
                        retire_after: None,
                        previous_jwk: None,
                        fence: 0,
                        distrust_active: false,
                        observers: std::collections::BTreeMap::new(),
                    };
                    Ok(Item::new(
                        rotation_key(domain, purpose),
                        serde_json::to_vec(&state).map_err(|_| inconsistent())?,
                    ))
                };
                let xrotation = stable_rotation(Purpose::X509, &xkey)?;
                let jrotation = stable_rotation(Purpose::Jwt, &jkey)?;
                let event = event.with("scope_hash", crate::digest(&bytes));
                let items = vec![
                    xkey,
                    jkey,
                    xrotation,
                    jrotation,
                    Item::new(manifest_key(domain), bytes),
                    Item::new(BOOTSTRAPPED, operation_id.as_bytes().to_vec()),
                ];
                let mut batch = Batch {
                    operation_id,
                    checks: items
                        .iter()
                        .map(|item| Condition::Absent {
                            key: item.key.clone(),
                        })
                        .collect(),
                    writes: items.into_iter().map(Mutation::Put).collect(),
                };
                // Completion and the two sealed keys are indivisible. Once active, even total
                // loss of the signer subtree cannot turn this branch back into bootstrap.
                batch.checks.push(revision(&bootstrap));
                batch.writes.push(Mutation::Put(Item::new(ENABLED, br#""active""#)));
                // Concurrent candidates use separate audit operations. Only the winning
                // transaction can publish; a loser must authenticate the winner below.
                match self
                    .state
                    .audit
                    .commit(AuditIntent::new(event, vec![revision(&pin)], None), batch)
                    .await
                {
                    Ok(_) | Err(Error::AlreadyExists(_)) => (),
                    Err(error) => return Err(error),
                }
            }
            _ => return Err(inconsistent()),
        }
        let snapshot = self.workload_snapshot(domain, pin).await?;
        for (purpose, item, jwk) in [
            (Purpose::X509, &snapshot.x509, &snapshot.public.x509),
            (Purpose::Jwt, &snapshot.jwt, &snapshot.public.jwt),
        ] {
            self.workload_rotation(domain, purpose, item).await?;
            let aad = binding(domain, purpose, snapshot.public.expiry(purpose), jwk)?;
            self.enc.open_workload_key(purpose, &aad, &item.value)?;
        }
        Ok(())
    }

    async fn workload_snapshot(&self, domain: &str, pin: Item) -> Result<Snapshot> {
        let backend = &self.state.backend;
        let choice = backend.get(ENABLED).await?;
        let signing_enabled = match choice.value.as_slice() {
            br#""active""# => true,
            br#""suspended""# => false,
            _ => return Err(inconsistent()),
        };
        let row = backend.get(&manifest_key(domain)).await?;
        let public: Manifest = serde_json::from_slice(&row.value).map_err(|_| inconsistent())?;
        let anchor = backend.get(BOOTSTRAPPED).await?;
        if public.schema_version != 2
            || public.domain != domain
            || anchor.value != public.release.operation_id.as_bytes()
        {
            return Err(inconsistent());
        }
        let drain = match backend.get(&drain_key(domain)).await {
            Ok(item) => Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
            Err(Error::NotFound(_)) => Condition::Absent {
                key: drain_key(domain),
            },
            Err(error) => return Err(error),
        };
        self.state
            .audit
            .verify_committed_state(&public.release, &row.revision, &crate::digest(&row.value))
            .await?;
        let x509 = backend.get(&workload_key(domain, Purpose::X509)).await?;
        let jwt = backend.get(&workload_key(domain, Purpose::Jwt)).await?;
        if [&anchor, &x509, &jwt]
            .iter()
            .any(|item| item.revision != row.revision)
        {
            return Err(inconsistent());
        }
        let checks = [&choice, &pin, &row, &anchor, &x509, &jwt]
            .into_iter()
            .map(revision)
            .chain(std::iter::once(drain))
            .collect::<Vec<_>>();
        backend.watermark(&checks).await?;
        Ok(Snapshot {
            public,
            x509,
            jwt,
            signing_enabled,
            checks,
        })
    }

    pub async fn active_workload_signer(
        &self,
        domain: &str,
        purpose: Purpose,
    ) -> Result<ActiveSigner> {
        let snapshot = self
            .workload_snapshot(domain, self.workload_pin(domain).await?)
            .await?;
        if !snapshot.signing_enabled
            || snapshot
                .checks
                .iter()
                .any(|c| matches!(c,Condition::Revision{key,..} if key==&drain_key(domain)))
        {
            return Err(Error::unavailable("workload signer is draining"));
        }
        let purpose_item = match purpose {
            Purpose::X509 => &snapshot.x509,
            Purpose::Jwt => &snapshot.jwt,
        };
        let mut checks = snapshot.checks;
        let phase = self
            .state
            .backend
            .get(&rotation_key(domain, purpose))
            .await?;
        let rotation: WorkloadRotation =
            serde_json::from_slice(&phase.value).map_err(|_| inconsistent())?;
        if rotation.purpose != purpose || rotation.revision != crate::digest(&purpose_item.value) {
            return Err(inconsistent());
        }
        if rotation.distrust_active || rotation.phase == WorkloadRotationPhase::Emergency {
            return Err(Error::access_denied("workload signer is emergency fenced"));
        }
        checks.push(revision(&phase));
        self.state.backend.watermark(&checks).await?;
        let not_after = snapshot.public.expiry(purpose);
        if self.state.observe_time().await? >= not_after {
            return Err(Error::access_denied("workload signer expired"));
        }
        let (item, jwk) = match purpose {
            Purpose::X509 => (snapshot.x509, snapshot.public.x509),
            Purpose::Jwt => (snapshot.jwt, snapshot.public.jwt),
        };
        let pkcs8 = self.enc.open_workload_key(
            purpose,
            &binding(domain, purpose, not_after, &jwk)?,
            &item.value,
        )?;
        Ok(ActiveSigner {
            domain: domain.to_owned(),
            purpose,
            pkcs8,
            jwk,
            not_after,
            backend_revision: item.revision,
            enc: self.enc.clone(),
            checks,
        })
    }

    /// Public-only path. No signer is constructed and no private key is decrypted.
    pub async fn workload_bundle(&self, domain: &str) -> Result<Value> {
        Ok(self.workload_bundle_guarded(domain).await?.0)
    }
    /// Predicates bind the public view to the caller's final read or acknowledgement transaction.
    pub async fn workload_bundle_guarded(&self, domain: &str) -> Result<(Value, Vec<Condition>)> {
        let snapshot = self
            .workload_snapshot(domain, self.workload_pin(domain).await?)
            .await?;
        let mut keys = Vec::new();
        let mut checks = snapshot.checks;
        for purpose in [Purpose::X509, Purpose::Jwt] {
            let item = match purpose {
                Purpose::X509 => &snapshot.x509,
                Purpose::Jwt => &snapshot.jwt,
            };
            let row = self
                .state
                .backend
                .get(&rotation_key(domain, purpose))
                .await?;
            checks.push(revision(&row));
            let (rotation, next) = self.workload_rotation(domain, purpose, item).await?;
            if rotation.phase == WorkloadRotationPhase::Emergency {
                continue;
            }
            if !rotation.distrust_active {
                keys.push(match purpose {
                    Purpose::X509 => snapshot.public.x509.clone(),
                    Purpose::Jwt => snapshot.public.jwt.clone(),
                });
            }
            if rotation.phase == WorkloadRotationPhase::Published {
                let next = next.ok_or_else(inconsistent)?;
                checks.push(revision(&next));
                #[derive(Deserialize)]
                struct Prepared {
                    jwk: Value,
                }
                let prepared: Prepared =
                    serde_json::from_slice(&next.value).map_err(|_| inconsistent())?;
                keys.push(prepared.jwk);
            } else if rotation.phase == WorkloadRotationPhase::Switched {
                if let Some(previous) = rotation.previous_jwk {
                    keys.push(previous);
                }
            }
        }
        self.state.backend.watermark(&checks).await?;
        Ok((serde_json::json!({ "keys": keys }), checks))
    }
    async fn workload_rotation(
        &self,
        domain: &str,
        purpose: Purpose,
        active: &Item,
    ) -> Result<(WorkloadRotation, Option<Item>)> {
        let key = rotation_key(domain, purpose);
        match self.state.backend.get(&key).await {
            Ok(item) => {
                let state: WorkloadRotation =
                    serde_json::from_slice(&item.value).map_err(|_| inconsistent())?;
                if state.purpose != purpose || state.revision != crate::digest(&active.value) {
                    return Err(inconsistent());
                }
                let next = if state.phase == WorkloadRotationPhase::Published {
                    let item = self.state.backend.get(&next_key(domain, purpose)).await?;
                    if state.next_revision.as_deref() != Some(crate::digest(&item.value).as_str()) {
                        return Err(inconsistent());
                    }
                    Some(item)
                } else {
                    None
                };
                Ok((state, next))
            }
            Err(Error::NotFound(_)) => Err(inconsistent()),
            Err(error) => Err(error),
        }
    }

    pub async fn publish_workload_rotation(
        &self,
        domain: &str,
        purpose: Purpose,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<WorkloadRotationStatus> {
        if operation_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("rotation identity and actor required"));
        }
        let pin = self.workload_pin(domain).await?;
        let active = self
            .state
            .backend
            .get(&workload_key(domain, purpose))
            .await?;
        let rotation = self
            .state
            .backend
            .get(&rotation_key(domain, purpose))
            .await?;
        let (old, _) = self.workload_rotation(domain, purpose, &active).await?;
        if !matches!(
            old.phase,
            WorkloadRotationPhase::Stable | WorkloadRotationPhase::Emergency
        ) {
            return Err(Error::access_denied(
                "workload rotation already in progress",
            ));
        }
        let now = self.state.observe_time().await?;
        let manifest = self.state.backend.get(&manifest_key(domain)).await?;
        let expiry = now
            .checked_add(Duration::from_secs(365 * 86400))
            .ok_or_else(inconsistent)?;
        let (jwk, sealed) = self.new_workload_key(domain, purpose, expiry)?;
        let next_generation = old.generation.checked_add(1).ok_or_else(inconsistent)?;
        let mut state = WorkloadRotation {
            purpose,
            phase: WorkloadRotationPhase::Published,
            revision: crate::digest(&active.value),
            next_revision: None,
            operation_id: operation_id.into(),
            generation: old.generation,
            next_generation: Some(next_generation),
            retire_after: None,
            previous_jwk: None,
            fence: old.fence.checked_add(1).ok_or_else(inconsistent)?,
            distrust_active: old.distrust_active,
            observers: std::collections::BTreeMap::new(),
        };
        #[derive(Serialize)]
        struct Next<'a> {
            jwk: &'a Value,
            sealed: &'a [u8],
            not_after: SystemTime,
        }
        let next_value = serde_json::to_vec(&Next {
            jwk: &jwk,
            sealed: &sealed.value,
            not_after: expiry,
        })
        .map_err(|_| inconsistent())?;
        state.next_revision = Some(crate::digest(&next_value));
        let next_item = Item::new(next_key(domain, purpose), next_value);
        let value = serde_json::to_vec(&state).map_err(|_| inconsistent())?;
        let event = AuditEvent::new("workload.signer.published")
            .with("domain", domain)
            .with("purpose", purpose.name())
            .with("actor", actor);
        let id = event.operation_id.clone();
        let mut all_checks = checks;
        all_checks.extend([
            revision(&pin),
            revision(&active),
            revision(&manifest),
            revision(&rotation),
        ]);
        self.state
            .audit
            .commit(
                AuditIntent::new(event, vec![revision(&pin)], None),
                Batch {
                    operation_id: id,
                    checks: all_checks,
                    writes: vec![
                        Mutation::Put(next_item),
                        Mutation::Put(Item::new(rotation_key(domain, purpose), value)),
                    ],
                },
            )
            .await?;
        self.workload_rotation_status(domain, purpose).await
    }

    /// The caller authenticates the managed instance, verifies its live proof, and supplies
    /// those same authority predicates to the acknowledgement transaction.
    pub async fn acknowledge_workload_rotation(
        &self,
        domain: &str,
        purpose: Purpose,
        operation_id: &str,
        lease: ObserverLease<'_>,
        checks: Vec<Condition>,
    ) -> Result<()> {
        let ObserverLease {
            instance_id: observer_id,
            actor,
            valid_until,
        } = lease;
        if operation_id.is_empty() || observer_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("observer identity required"));
        }
        let active = self
            .state
            .backend
            .get(&workload_key(domain, purpose))
            .await?;
        let rotation = self
            .state
            .backend
            .get(&rotation_key(domain, purpose))
            .await?;
        let mut state: WorkloadRotation =
            serde_json::from_slice(&rotation.value).map_err(|_| inconsistent())?;
        if state.phase != WorkloadRotationPhase::Published || state.operation_id != operation_id {
            return Err(Error::access_denied(
                "workload rotation is not awaiting acknowledgement",
            ));
        }
        let registration = self
            .state
            .backend
            .get(&observer_key(domain, purpose, observer_id))
            .await
            .map_err(|_| Error::access_denied("observer is not managed"))?;
        let now = self.state.observe_time().await?;
        if valid_until <= now {
            return Err(Error::access_denied("observer lease already expired"));
        }
        let lease_until = valid_until.min(
            now.checked_add(Duration::from_secs(30))
                .ok_or_else(inconsistent)?,
        );
        state.observers.insert(
            observer_id.into(),
            ObserverAck {
                revision: state.next_revision.clone().ok_or_else(inconsistent)?,
                registration_revision: registration.revision.clone(),
                actor: actor.into(),
                valid_until: lease_until,
                fence: state.fence,
            },
        );
        let event = AuditEvent::new("workload.signer.acknowledged")
            .with("domain", domain)
            .with("purpose", purpose.name())
            .with("observer", observer_id)
            .with("actor", actor);
        let value = serde_json::to_vec(&state).map_err(|_| inconsistent())?;
        let mut conditions = checks;
        conditions.extend([
            revision(&active),
            revision(&rotation),
            revision(&registration),
        ]);
        self.state
            .audit
            .commit(
                AuditIntent::new(event, vec![revision(&active)], Some(lease_until)),
                Batch {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    checks: conditions,
                    writes: vec![Mutation::Put(Item::new(
                        rotation_key(domain, purpose),
                        value,
                    ))],
                },
            )
            .await?;
        Ok(())
    }

    pub async fn switch_workload_rotation(
        &self,
        domain: &str,
        purpose: Purpose,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<WorkloadRotationStatus> {
        if operation_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("rotation identity and actor required"));
        }
        let active = self
            .state
            .backend
            .get(&workload_key(domain, purpose))
            .await?;
        let rotation = self
            .state
            .backend
            .get(&rotation_key(domain, purpose))
            .await?;
        let mut state: WorkloadRotation =
            serde_json::from_slice(&rotation.value).map_err(|_| inconsistent())?;
        if state.phase != WorkloadRotationPhase::Published || state.operation_id != operation_id {
            return Err(Error::access_denied("workload rotation is not published"));
        }
        let observer_set = self
            .state
            .backend
            .get(&observer_set_key(domain, purpose))
            .await
            .map_err(|_| Error::access_denied("observer set is not managed"))?;
        let observers = self
            .state
            .backend
            .get_range(
                &format!("/workload/observers/{}/{}/", domain, purpose.name()),
                &format!(
                    "/workload/observers/{}/{}/\u{10ffff}",
                    domain,
                    purpose.name()
                ),
                0,
            )
            .await?;
        let observer_conditions = observers
            .iter()
            .map(revision)
            .chain(std::iter::once(revision(&observer_set)));
        let next = self.state.backend.get(&next_key(domain, purpose)).await?;
        let now = self.state.observe_time().await?;
        let next_digest = crate::digest(&next.value);
        let mut barrier_until = None;
        for item in &observers {
            let id = item.key.rsplit('/').next().ok_or_else(inconsistent)?;
            let ack = state
                .observers
                .get(id)
                .filter(|ack| {
                    ack.revision == next_digest
                        && ack.registration_revision == item.revision
                        && ack.fence == state.fence
                        && ack.valid_until > now
                })
                .ok_or_else(|| Error::access_denied("managed observer barrier pending"))?;
            barrier_until = Some(
                ack.valid_until
                    .min(barrier_until.unwrap_or(ack.valid_until)),
            );
        }
        let barrier_until =
            barrier_until.ok_or_else(|| Error::access_denied("no managed observer"))?;
        #[derive(Deserialize)]
        struct Next {
            jwk: Value,
            sealed: Vec<u8>,
            not_after: SystemTime,
        }
        let prepared: Next = serde_json::from_slice(&next.value).map_err(|_| inconsistent())?;
        let manifest = self.state.backend.get(&manifest_key(domain)).await?;
        let mut public: Manifest =
            serde_json::from_slice(&manifest.value).map_err(|_| inconsistent())?;
        if state.next_revision.as_deref() != Some(next_digest.as_str())
            || state.revision != crate::digest(&active.value)
            || prepared.not_after <= now
        {
            return Err(inconsistent());
        }
        let previous_jwk = match purpose {
            Purpose::X509 => public.x509.clone(),
            Purpose::Jwt => public.jwt.clone(),
        };
        match purpose {
            Purpose::X509 => {
                public.x509 = prepared.jwk;
                public.x509_not_after = prepared.not_after;
            }
            Purpose::Jwt => {
                public.jwt = prepared.jwk;
                public.jwt_not_after = prepared.not_after;
            }
        }
        state.previous_jwk = (!state.distrust_active).then_some(previous_jwk);
        state.distrust_active = false;
        state.phase = WorkloadRotationPhase::Switched;
        state.revision = crate::digest(&prepared.sealed);
        state.next_revision = None;
        state.generation = state.next_generation.take().ok_or_else(inconsistent)?;
        // Every old issue is fenced at switch. Its policy TTL starts no later than
        // barrier_until (the latest instant this transaction can commit).
        let max_ttl = match purpose {
            Purpose::X509 => 900,
            Purpose::Jwt => 300,
        };
        state.retire_after = Some(
            barrier_until
                .checked_add(Duration::from_secs(max_ttl + 60))
                .ok_or_else(inconsistent)?,
        );
        let jwt_active = self
            .state
            .backend
            .get(&workload_key(domain, Purpose::Jwt))
            .await?;
        let x509_active = self
            .state
            .backend
            .get(&workload_key(domain, Purpose::X509))
            .await?;
        let anchor = self.state.backend.get(BOOTSTRAPPED).await?;
        let event = AuditEvent::new("workload.signer.switched")
            .with("domain", domain)
            .with("purpose", purpose.name())
            .with("actor", actor);
        public.release = event.release_ref();
        let manifest_value = serde_json::to_vec(&public).map_err(|_| inconsistent())?;
        let state_value = serde_json::to_vec(&state).map_err(|_| inconsistent())?;
        let mut conditions = checks;
        conditions.extend([
            revision(&active),
            revision(&rotation),
            revision(&manifest),
            revision(&next),
            revision(&jwt_active),
            revision(&x509_active),
            revision(&anchor),
        ]);
        conditions.extend(observer_conditions);
        let event = event.with("scope_hash", crate::digest(&manifest_value));
        let event_operation = event.operation_id.clone();
        let mut writes = vec![
            Mutation::Delete {
                key: next.key,
                expected_revision: Some(next.revision),
            },
            Mutation::Put(Item::new(workload_key(domain, purpose), prepared.sealed)),
            Mutation::Put(Item::new(manifest_key(domain), manifest_value)),
            Mutation::Put(Item::new(BOOTSTRAPPED, event_operation.as_bytes().to_vec())),
            Mutation::Put(Item::new(rotation_key(domain, purpose), state_value)),
        ];
        if purpose == Purpose::X509 {
            writes.push(Mutation::Put(Item::new(
                workload_key(domain, Purpose::Jwt),
                jwt_active.value,
            )));
        } else {
            writes.push(Mutation::Put(Item::new(
                workload_key(domain, Purpose::X509),
                x509_active.value,
            )));
        }
        self.state
            .audit
            .commit(
                AuditIntent::new(event, vec![revision(&active)], Some(barrier_until)),
                Batch {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    checks: conditions,
                    writes,
                },
            )
            .await?;
        self.workload_rotation_status(domain, purpose).await
    }

    pub async fn workload_rotation_status(
        &self,
        domain: &str,
        purpose: Purpose,
    ) -> Result<WorkloadRotationStatus> {
        let active = self
            .state
            .backend
            .get(&workload_key(domain, purpose))
            .await?;
        let (state, _) = self.workload_rotation(domain, purpose, &active).await?;
        // Informational lease display only. A public monitor poll must not append a
        // durable clock audit event. The switch rechecks the clock and expiry at commit.
        let now = SystemTime::now();
        let mut pending_observers = Vec::new();
        if state.phase == WorkloadRotationPhase::Published {
            let prefix = format!("/workload/observers/{domain}/{}/", purpose.name());
            for row in self
                .state
                .backend
                .get_range(&prefix, &format!("{prefix}\u{10ffff}"), 0)
                .await?
            {
                let id = row.key.strip_prefix(&prefix).ok_or_else(inconsistent)?;
                if state.observers.get(id).is_none_or(|a| {
                    a.valid_until <= now
                        || a.registration_revision != row.revision
                        || a.fence != state.fence
                        || Some(&a.revision) != state.next_revision.as_ref()
                }) {
                    pending_observers.push(id.to_owned());
                }
            }
        }
        Ok(WorkloadRotationStatus {
            purpose,
            phase: state.phase,
            revision: state.revision,
            next_revision: state.next_revision,
            operation_id: state.operation_id,
            generation: state.generation,
            next_generation: state.next_generation,
            retire_after: state.retire_after,
            fence: state.fence,
            pending_observers,
        })
    }
    pub async fn retire_workload_rotation(
        &self,
        domain: &str,
        purpose: Purpose,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<WorkloadRotationStatus> {
        let now = self.state.observe_time().await?;
        self.retire_at(domain, purpose, operation_id, actor, checks, now)
            .await
    }

    async fn retire_at(
        &self,
        domain: &str,
        purpose: Purpose,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
        now: SystemTime,
    ) -> Result<WorkloadRotationStatus> {
        if operation_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("rotation identity and actor required"));
        }
        let active = self
            .state
            .backend
            .get(&workload_key(domain, purpose))
            .await?;
        let rotation = self
            .state
            .backend
            .get(&rotation_key(domain, purpose))
            .await?;
        let mut state: WorkloadRotation =
            serde_json::from_slice(&rotation.value).map_err(|_| inconsistent())?;
        if state.phase != WorkloadRotationPhase::Switched
            || state.operation_id != operation_id
            || state.retire_after.is_none_or(|deadline| now < deadline)
        {
            return Err(Error::access_denied(
                "workload signer retirement deadline not reached",
            ));
        }
        state.phase = WorkloadRotationPhase::Stable;
        state.operation_id = format!("{operation_id}:retired");
        state.retire_after = None;
        state.previous_jwk = None;
        state.observers.clear();
        state.fence = state.fence.checked_add(1).ok_or_else(inconsistent)?;
        let value = serde_json::to_vec(&state).map_err(|_| inconsistent())?;
        let event = AuditEvent::new("workload.signer.retired")
            .with("domain", domain)
            .with("purpose", purpose.name())
            .with("actor", actor);
        let mut conditions = checks;
        conditions.extend([revision(&active), revision(&rotation)]);
        self.state
            .audit
            .commit(
                AuditIntent::new(event, vec![revision(&active)], None),
                Batch {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    checks: conditions,
                    writes: vec![Mutation::Put(Item::new(
                        rotation_key(domain, purpose),
                        value,
                    ))],
                },
            )
            .await?;
        self.workload_rotation_status(domain, purpose).await
    }

    pub async fn emergency_fence_workload_signer(
        &self,
        domain: &str,
        purpose: Purpose,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<WorkloadRotationStatus> {
        if actor.is_empty() {
            return Err(Error::bad_parameter("emergency actor required"));
        }
        let active = self
            .state
            .backend
            .get(&workload_key(domain, purpose))
            .await?;
        let rotation = self
            .state
            .backend
            .get(&rotation_key(domain, purpose))
            .await?;
        let mut state: WorkloadRotation =
            serde_json::from_slice(&rotation.value).map_err(|_| inconsistent())?;
        if state.revision != crate::digest(&active.value) || state.purpose != purpose {
            return Err(inconsistent());
        }
        let discard_pending = state.phase == WorkloadRotationPhase::Published;
        state.distrust_active = true;
        state.previous_jwk = None;
        state.next_revision = None;
        state.next_generation = None;
        state.retire_after = None;
        state.phase = WorkloadRotationPhase::Emergency;
        state.operation_id = format!("emergency:{}", uuid::Uuid::new_v4());
        state.fence = state.fence.checked_add(1).ok_or_else(inconsistent)?;
        state.observers.clear();
        let value = serde_json::to_vec(&state).map_err(|_| inconsistent())?;
        let event = AuditEvent::new("workload.signer.emergency_fenced")
            .with("domain", domain)
            .with("purpose", purpose.name())
            .with("actor", actor);
        let mut conditions = checks;
        conditions.extend([revision(&active), revision(&rotation)]);
        let mut writes = vec![Mutation::Put(Item::new(
            rotation_key(domain, purpose),
            value,
        ))];
        if discard_pending {
            writes.push(Mutation::Delete {
                key: next_key(domain, purpose),
                expected_revision: None,
            });
        }
        self.state
            .audit
            .commit(
                AuditIntent::new(event, vec![revision(&active)], None),
                Batch {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    checks: conditions,
                    writes,
                },
            )
            .await?;
        self.workload_rotation_status(domain, purpose).await
    }
}

pub struct ObserverLease<'a> {
    pub instance_id: &'a str,
    pub actor: &'a str,
    pub valid_until: SystemTime,
}
