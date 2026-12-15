//! A permanent claim for (reviewed binding, signed pod UID); expiry never frees a claim.
use crate::{dto::ApiError, handlers::AuthRequest, AuthState};
use axum::{extract::State, Json};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_authclient::workload_enrollment::{
    WorkloadEnrollmentRequest as Request, WorkloadEnrollmentResponse as Response,
    WorkloadRenewalRequest,
};
use pw_backend::{authority::AdmissionChecks, Batch, Condition, Item, Mutation};
use pw_ca::{canonical_digest, CaOperationState, Issuer, TlsCertReq};
use pw_credentials::{bot_instance_key, bot_key, BotInstance, BotRecord};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::SystemTime};
#[derive(Clone, Serialize, Deserialize)]
pub struct EnrollmentSnapshot {
    pub binding: String,
    pub issuer_profile: String,
    pub pod_uid: String,
    pub service_account_uid: String,
    pub namespace: String,
    pub service_account: String,
    pub role: String,
    pub bot_name: String,
    pub instance_id: String,
    pub generation: u64,
    pub expires_at: SystemTime,
    pub ca_operation: String,
    digest: String,
    pub(super) checks: Vec<Condition>,
    claim: ReleaseRef,
}
fn denied() -> Error {
    Error::access_denied("workload enrollment is not authorized")
}

/// Resolve the configured Kubernetes issuer profile by the authenticated binding.
///
/// Bindings are opaque identifiers: never fall back to a default profile or
/// match on bot/role, since doing so would let one reviewed binding borrow
/// another binding's admission authority.
pub(crate) fn profile_for_binding<'a>(
    state: &'a AuthState,
    binding: &str,
) -> Result<&'a pw_join::K8sBotProfile> {
    state
        .workload_bot_profiles
        .get(binding)
        .filter(|profile| state.workload_trust_domain.is_some() && profile.name == binding)
        .map(std::sync::Arc::as_ref)
        .ok_or_else(denied)
}
fn revision(item: &Item) -> Condition {
    Condition::Revision {
        key: item.key.clone(),
        revision: item.revision.clone(),
    }
}
fn decode<T: serde::de::DeserializeOwned>(item: &Item) -> Result<T> {
    serde_json::from_slice(&item.value).map_err(|_| denied())
}
fn encode<T: Serialize>(key: &str, v: &T) -> Result<Mutation> {
    Ok(Mutation::Put(Item::new(
        key,
        serde_json::to_vec(v).map_err(|_| Error::internal("workload claim encoding"))?,
    )))
}
pub fn enrollment_key(binding: &str, pod: &str) -> String {
    format!("/workload/enrollments/{binding}/{pod}")
}
pub(crate) fn revocation_key(bot: &str, instance: &str) -> String {
    format!("/workload/enrollment-revoked/{bot}/{instance}")
}
pub async fn resolve(
    state: &AuthState,
    binding: &str,
    pod: &str,
    now: SystemTime,
) -> Result<(EnrollmentSnapshot, Condition)> {
    let backend = &state.backend;
    let item = backend.get(&enrollment_key(binding, pod)).await?;
    let mut record: EnrollmentSnapshot = decode(&item)?;
    if record.binding != binding || record.pod_uid != pod || record.expires_at <= now {
        return Err(denied());
    }
    // Existing pre-upgrade snapshots may lack this predicate. It must survive
    // through release CAS and monitor checks, not just a point-in-time get.
    let fence = Condition::Absent {
        key: revocation_key(&record.bot_name, &record.instance_id),
    };
    if !record.checks.contains(&fence) {
        record.checks.push(fence);
    }
    if state
        .audit
        .check_release(&record.claim)
        .await?
        .committed_revision
        != item.revision
    {
        return Err(denied());
    }
    backend.watermark(&record.checks).await?;
    Ok((record, revision(&item)))
}
struct Parent {
    instance: String,
    generation: u64,
    pod: String,
    origin: String,
    checks: Vec<Condition>,
}
pub async fn enroll(
    State(state): State<Arc<AuthState>>,
    Json(input): Json<Request>,
) -> std::result::Result<Json<Response>, ApiError> {
    Ok(Json(issue(&state, input, None).await?))
}
pub(crate) async fn renew(
    State(state): State<Arc<AuthState>>,
    headers: AuthRequest,
    Json(input): Json<WorkloadRenewalRequest>,
) -> std::result::Result<Json<Response>, ApiError> {
    let context = headers.context()?;
    let cert = context.certificate().ok_or_else(denied)?;
    let bot = profile_for_binding(&state, &input.binding)?.bot_name();
    if cert.identity.username != bot
        || cert.cluster != state.cluster
        || !cert.renewable
        || cert.identity.roles != ["bot"]
        || cert.bot_instance.as_deref() != Some(&input.instance_id)
        || cert.generation != Some(input.generation)
        || context.expires_at() <= SystemTime::now()
    {
        return Err(denied().into());
    }
    let origin = pw_ca::credential_origin(
        state.backend.as_ref(),
        state.audit.as_ref(),
        context.certificate_fingerprint().ok_or_else(denied)?,
    )
    .await?;
    let parent = Parent {
        instance: input.instance_id,
        generation: input.generation,
        pod: input.pod_uid,
        checks: origin.authority_conditions(),
        origin: origin.operation_id,
    };
    Ok(Json(
        issue(
            &state,
            Request {
                binding: input.binding,
                operation_id: input.operation_id,
                assertion_jwt: input.assertion_jwt,
                csr_pem: input.csr_pem,
            },
            Some(parent),
        )
        .await?,
    ))
}
async fn issue(state: &AuthState, input: Request, parent: Option<Parent>) -> Result<Response> {
    let profile = profile_for_binding(state, &input.binding)?;
    if input.operation_id.is_empty()
        || input.operation_id.len() > 128
        || input.csr_pem.len() > 65536
        || input.assertion_jwt.len() > 32768
    {
        return Err(Error::bad_parameter("invalid workload enrollment request"));
    }
    let now = SystemTime::now();
    let profile_check = profile.authority_condition().await?;
    let proof = profile.verify_enrollment(&input.assertion_jwt, now)?;
    let pod = proof.pod_uid();
    if parent.as_ref().is_some_and(|p| p.pod != pod) {
        return Err(denied());
    }
    let fp = pw_ca::workload_csr_fingerprint(&input.csr_pem)?;
    let bot = profile.bot_name();
    let role = profile.role();
    if matches!(
        role,
        "" | "bot" | "admin" | "proxy" | pw_identity::WORKLOAD_ISSUER_ROLE
    ) {
        return Err(denied());
    }
    let bot_item = state.backend.get(&bot_key(bot)).await?;
    let approved: BotRecord = decode(&bot_item)?;
    if approved.name != bot || !approved.permitted_roles.iter().any(|r| r == role) {
        return Err(denied());
    }
    let roles = state.roles.authority(&[role.to_owned()]).await?;
    if !roles.roles.contains_key(role) {
        return Err(denied());
    }
    let mut guards = state.locks.check_subject_guarded(bot).await?;
    guards.extend(roles.checks);
    guards.add_conditions(vec![profile_check, revision(&bot_item)]);
    let key = enrollment_key(&input.binding, pod);
    let live_key = format!("/workload/enrollment-live/{}", canonical_digest(&key)?);
    let instance = format!("wi-{}", canonical_digest(&(&input.binding, pod))?);
    guards.add_conditions(vec![Condition::Absent {
        key: revocation_key(bot, &instance),
    }]);
    let enduring = guards.conditions().to_vec();
    if parent.as_ref().is_some_and(|p| p.instance != instance) {
        return Err(denied());
    }
    // Rotation of the projected token is allowed on a retried operation, but only a new
    // valid assertion for the same signed recipient can recover the original public certificate.
    let digest = canonical_digest(&(
        &key,
        &fp,
        &parent.as_ref().map(|p| (&p.origin, p.generation)),
        &input.operation_id,
    ))?;
    let operation = format!(
        "wi-enroll:{}",
        canonical_digest(&(&input.binding, &input.operation_id))?
    );
    let ikey = bot_instance_key(bot, &instance);
    let generation = parent
        .as_ref()
        .map_or(Some(1), |p| p.generation.checked_add(1))
        .ok_or_else(denied)?;
    let receipt = ReleaseRef {
        operation_id: operation.clone(),
        phase: "claim".into(),
    };
    let observed = match state.backend.get(&key).await {
        Ok(item) => Some((decode::<EnrollmentSnapshot>(&item)?, item)),
        Err(Error::NotFound(_)) => None,
        Err(e) => return Err(e),
    };
    if !observed
        .as_ref()
        .is_some_and(|(r, _)| r.ca_operation == operation && r.digest == digest)
    {
        let (mut exclusive, created) = match (&parent, &observed) {
            (None, None) => (
                vec![
                    Condition::Absent { key: key.clone() },
                    Condition::Absent { key: ikey.clone() },
                ],
                proof.issued_at(),
            ),
            (Some(p), Some((r, item)))
                if r.ca_operation == p.origin
                    && r.generation == p.generation
                    && r.expires_at > now =>
            {
                let old = state.backend.get(&ikey).await?;
                let inst: BotInstance = decode(&old)?;
                if inst.bot_name != bot
                    || old.revision != item.revision
                    || inst.instance_id != instance
                    || inst.generation != p.generation
                {
                    return Err(denied());
                }
                if state
                    .audit
                    .check_release(&r.claim)
                    .await?
                    .committed_revision
                    != item.revision
                {
                    return Err(denied());
                }
                let mut checks = r.checks.clone();
                // The previous credential's origin is a precondition of consuming that
                // generation, not an enduring dependency on a now-obsolete instance revision.
                checks.extend_from_slice(&p.checks);
                checks.push(Condition::Revision {
                    key: live_key.clone(),
                    revision: item.revision.clone(),
                });
                checks.extend([revision(&old), revision(item)]);
                (checks, inst.created)
            }
            _ => return Err(denied()),
        };
        exclusive.push(Condition::Absent {
            key: format!("/workload/enrollment-operations/{operation}"),
        });
        let cap = proof
            .issued_at()
            .checked_add(state.join_cert_ttl)
            .ok_or_else(denied)?;
        if cap <= now {
            return Err(denied());
        }
        let expires = pw_backend::canonical_expiry(proof.expires_at().min(cap))?;
        let r = EnrollmentSnapshot {
            binding: input.binding.clone(),
            issuer_profile: profile.name.clone(),
            pod_uid: pod.into(),
            service_account_uid: proof.service_account_uid().into(),
            namespace: proof.namespace().into(),
            service_account: proof.service_account().into(),
            role: role.into(),
            bot_name: bot.into(),
            instance_id: instance.clone(),
            generation,
            expires_at: expires,
            ca_operation: operation.clone(),
            digest: digest.clone(),
            checks: enduring,
            claim: receipt.clone(),
        };
        let inst = BotInstance {
            bot_name: bot.into(),
            instance_id: instance.clone(),
            generation,
            created,
            last_renewal: proof.issued_at(),
            last_operation_id: Some(operation.clone()),
        };
        let batch = Batch {
            operation_id: format!("{operation}:claim"),
            checks: exclusive,
            writes: vec![
                encode(&key, &r)?,
                encode(&ikey, &inst)?,
                Mutation::Put(Item::new(live_key, vec![]).with_expiry(expires)),
                encode(
                    &format!("/workload/enrollment-operations/{operation}"),
                    &digest,
                )?,
            ],
        };
        let event = AuditEvent::new("workload.bot.claim")
            .for_operation(&operation, "claim")
            .with("bot", bot)
            .with("instance", &instance);
        let claimed = guards
            .clone()
            .commit(|checks| async move {
                state
                    .audit
                    .commit(AuditIntent::new(event, checks, Some(expires)), batch)
                    .await
            })
            .await;
        match claimed {
            Ok(_) => {}
            // AlreadyExists can mean a changed payload reusing an operation identity. It is not
            // evidence that this request's claim committed, so fail closed instead of resolving
            // to a misleading 404 or another request's claim.
            Err(Error::AlreadyExists(_)) => return Err(denied()),
            Err(e) => return Err(e),
        }
    }
    let (r, fence) = resolve(state, &input.binding, pod, SystemTime::now()).await?;
    let item = state.backend.get(&ikey).await?;
    let inst: BotInstance = decode(&item)?;
    let claim_revision = state
        .audit
        .check_release(&receipt)
        .await?
        .committed_revision;
    if r.digest != digest
        || r.ca_operation != operation
        || r.generation != generation
        || inst.generation != generation
        || inst.instance_id != instance
        || inst.bot_name != bot
        || claim_revision != item.revision
        || !matches!(&fence, Condition::Revision{revision,..} if revision==&claim_revision)
    {
        return Err(denied());
    }
    guards.add_conditions(r.checks.clone());
    guards.add_conditions(vec![fence, revision(&item)]);
    certificate(state, guards, r, &input, proof.expires_at()).await
}
async fn certificate(
    state: &AuthState,
    guards: AdmissionChecks,
    r: EnrollmentSnapshot,
    input: &Request,
    projection_expires: SystemTime,
) -> Result<Response> {
    guards
        .commit(|checks| async move {
            let actor = &r.bot_name;
            if projection_expires <= SystemTime::now() || r.expires_at <= SystemTime::now() {
                return Err(denied());
            }
            let status = match state.ca.operation_status(&r.ca_operation, actor).await {
                Ok(status) => status,
                Err(Error::NotFound(_)) => {
                    let req = TlsCertReq {
                        operation_id: r.ca_operation.clone(),
                        actor: actor.clone(),
                        username: actor.clone(),
                        roles: vec!["bot".into()],
                        traits: Default::default(),
                        cluster: state.cluster.clone(),
                        ttl: state.join_cert_ttl,
                        expires: Some(r.expires_at),
                        renewable: true,
                        bot_name: Some(actor.clone()),
                        pinned_ip: None,
                        route_to_app: None,
                        route_to_database: None,
                        route_to_cluster: None,
                        bot_instance: Some(r.instance_id.clone()),
                        generation: Some(r.generation),
                        host_binding: None,
                        mfa_verified: false,
                        checks: checks.clone(),
                    };
                    // Another replica may be signing this exact operation. Only the CA's
                    // accepted journal can release its public certificate in either case.
                    match state.ca.issue_tls_csr(req, &input.csr_pem).await {
                        Ok(_) | Err(Error::AlreadyExists(_)) => {}
                        Err(e) => return Err(e),
                    }
                    state.ca.operation_status(&r.ca_operation, actor).await?
                }
                Err(e) => return Err(e),
            };
            if status.state != CaOperationState::Committed || status.release_ref.is_none() {
                return Err(Error::unavailable(
                    "workload certificate operation not committed",
                ));
            }
            let mut checks = checks;
            checks.extend(status.release_checks);
            state.backend.watermark(&checks).await?;
            let expires_at = status.expires.ok_or_else(denied)?;
            if expires_at <= SystemTime::now() || projection_expires <= SystemTime::now() {
                return Err(denied());
            }
            Ok(Response {
                binding: r.binding,
                pod_uid: r.pod_uid,
                instance_id: r.instance_id,
                generation: r.generation,
                expires_at,
                accepted_operation: input.operation_id.clone(),
                cert_pem: status.public_certificate.ok_or_else(denied)?,
            })
        })
        .await
}
