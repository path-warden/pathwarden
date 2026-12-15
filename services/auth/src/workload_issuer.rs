//! Auth owns the issuer grant. The cluster certificate is a locator, not authorization.
//! Both bundle access by a child and SVID issuance verify the same live grant.
use crate::{
    dto::ApiError,
    handlers::AuthRequest,
    workload_enrollment::{self, EnrollmentSnapshot},
    AuthState,
};
use axum::{extract::State, Json};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{authority::AdmissionChecks, Batch, Condition, Item, Mutation};
use pw_ca::{
    canonical_digest, credential_origin, workload::ActiveSigner, workload_csr_fingerprint,
    CaOperationState, Issuer, TlsCertReq,
};
use pw_credentials::{bot_instance_key, bot_key, BotInstance, BotRecord};
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, WORKLOAD_ISSUER_ROLE};
use pw_rbac::workload::{
    authorize_and_select, registry, IssuanceQuery, KubernetesRecipient, WorkloadRecipient,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

pub(crate) fn failure_diagnostic(operation: &str, stage: &'static str, error: &Error) {
    let class = match error {
        Error::AlreadyExists(_) => "already_exists",
        Error::Indeterminate(_) => "indeterminate",
        Error::Unavailable(_) => "unavailable",
        Error::Internal(_) => "internal",
        _ => return,
    };
    tracing::warn!(
        "workload_issue_failure op={} stage={} class={}",
        operation,
        stage,
        class
    );
}

pub(crate) fn issue_operation(fingerprint: &str, operation: &str) -> Result<String> {
    Ok(format!(
        "wi-issue:{}",
        canonical_digest(&(fingerprint, operation))?
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRequest {
    binding: String,
    pod_uid: String,
    delegated_role: String,
    csr_pem: String,
    operation_id: String,
}
#[derive(Serialize)]
pub struct DelegateResponse {
    cert_pem: String,
    expires_at: SystemTime,
}
#[derive(Serialize, Deserialize, PartialEq)]
struct Grant {
    operation: String,
    digest: String,
    parent: String,
    parent_fingerprint: String,
    binding: String,
    pod: String,
    instance: String,
    generation: u64,
    role: String,
    bot: String,
    until: SystemTime,
    checks: Vec<Condition>,
}
fn deny() -> Error {
    Error::access_denied("workload identity not available")
}
fn rev(i: &Item) -> Condition {
    Condition::Revision {
        key: i.key.clone(),
        revision: i.revision.clone(),
    }
}
fn decode<T: serde::de::DeserializeOwned>(item: &Item) -> Result<T> {
    serde_json::from_slice(&item.value).map_err(|_| deny())
}
fn request_id(op: &str) -> Result<()> {
    if op.is_empty() || op.len() > 128 || op.chars().any(char::is_control) {
        Err(Error::bad_parameter("invalid workload operation ID"))
    } else {
        Ok(())
    }
}
async fn live(
    state: &AuthState,
    binding: &str,
    pod: &str,
) -> Result<(EnrollmentSnapshot, AdmissionChecks)> {
    let profile = workload_enrollment::profile_for_binding(state, binding)?;
    let mut g = state.locks.check_subject_guarded(profile.bot_name()).await?;
    let (e, claim) = workload_enrollment::resolve(state, binding, pod, SystemTime::now()).await?;
    let bot = state.backend.get(&bot_key(&e.bot_name)).await?;
    let record: BotRecord = decode(&bot)?;
    let instance = state
        .backend
        .get(&bot_instance_key(&e.bot_name, &e.instance_id))
        .await?;
    let i: BotInstance = decode(&instance)?;
    if i.generation != e.generation
        || !matches!(&claim, Condition::Revision{revision,..} if revision == &instance.revision)
        || i.instance_id != e.instance_id
        || i.bot_name != e.bot_name
        || record.name != e.bot_name
        || !record.permitted_roles.contains(&e.role)
        || profile.bot_name() != e.bot_name
        || profile.role() != e.role
    {
        return Err(deny());
    }
    let roles = state.roles.authority(std::slice::from_ref(&e.role)).await?;
    if !roles.roles.contains_key(&e.role) {
        return Err(deny());
    }
    g.extend(roles.checks);
    g.add_conditions(vec![
        claim,
        rev(&bot),
        rev(&instance),
        profile.authority_condition().await?,
    ]);
    g.add_conditions(e.checks.clone());
    Ok((e, g))
}
async fn accepted(state: &AuthState, key: &str, operation: &str, phase: &str) -> Result<Item> {
    let item = state.backend.get(key).await?;
    if state
        .audit
        .check_release(&ReleaseRef {
            operation_id: operation.into(),
            phase: phase.into(),
        })
        .await?
        .committed_revision
        != item.revision
    {
        return Err(deny());
    }
    Ok(item)
}
async fn publish(
    state: &AuthState,
    g: AdmissionChecks,
    data: Item,
    operation: &str,
    phase: &str,
    expires: SystemTime,
) -> Result<Item> {
    let key = data.key.clone();
    match state.backend.get(&key).await {
        Ok(_) => {}
        Err(Error::NotFound(_)) => {
            let event = AuditEvent::new("workload.issuer_grant").for_operation(operation, phase);
            let batch = Batch {
                operation_id: format!("{operation}:{phase}"),
                checks: vec![Condition::Absent { key: key.clone() }],
                writes: vec![Mutation::Put(data.with_expiry(expires))],
            };
            match g
                .commit(|checks| async move {
                    state
                        .audit
                        .commit(AuditIntent::new(event, checks, Some(expires)), batch)
                        .await
                })
                .await
            {
                Ok(_) | Err(Error::AlreadyExists(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    }
    accepted(state, &key, operation, phase).await
}
pub(crate) async fn delegate(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Json(input): Json<DelegateRequest>,
) -> std::result::Result<Json<DelegateResponse>, ApiError> {
    let parent = req.context()?;
    request_id(&input.operation_id)?;
    let cert = parent.certificate().ok_or_else(deny)?;
    let fp = parent.certificate_fingerprint().ok_or_else(deny)?;
    let (e, mut g) = live(&state, &input.binding, &input.pod_uid).await?;
    if !cert.renewable
        || cert.cluster != state.cluster
        || cert.identity.roles != ["bot"]
        || cert.bot_instance.as_deref() != Some(&e.instance_id)
        || cert.generation != Some(e.generation)
        || cert.identity.username != e.bot_name
        || cert.bot_name.as_deref() != Some(&e.bot_name)
        || e.role != input.delegated_role
    {
        return Err(deny().into());
    }
    let origin = credential_origin(state.backend.as_ref(), state.audit.as_ref(), fp).await?;
    if origin.operation_id != e.ca_operation {
        return Err(deny().into());
    }
    g.add_conditions(origin.authority_conditions());
    let operation = format!(
        "wi-delegate:{}",
        canonical_digest(&(&input.operation_id, fp))?
    );
    let digest = canonical_digest(&(
        &operation,
        &input.binding,
        &input.pod_uid,
        &e.role,
        workload_csr_fingerprint(&input.csr_pem)?,
    ))?;
    let until = e.expires_at.min(parent.expires_at()).min(origin.expires);
    if until <= SystemTime::now() {
        return Err(deny().into());
    }
    let grant = Grant {
        operation: operation.clone(),
        digest,
        parent: origin.operation_id,
        parent_fingerprint: fp.into(),
        binding: e.binding,
        pod: e.pod_uid,
        bot: e.bot_name.clone(),
        instance: e.instance_id,
        generation: e.generation,
        role: e.role,
        until,
        checks: g.conditions().to_vec(),
    };
    let bytes = serde_json::to_vec(&grant).map_err(|_| deny())?;
    let reserve = publish(
        &state,
        g.clone(),
        Item::new(format!("/workload/delegations/{operation}"), bytes),
        &operation,
        "reserve",
        until,
    )
    .await?;
    if decode::<Grant>(&reserve)? != grant {
        return Err(deny().into());
    }
    g.add_conditions(vec![rev(&reserve)]);
    let response = g
        .commit(|checks| async move {
            let status = match state.ca.operation_status(&operation, &e.bot_name).await {
                Ok(status) => status,
                Err(Error::NotFound(_)) => {
                    state
                        .ca
                        .issue_tls_csr(
                            TlsCertReq {
                                operation_id: operation.clone(),
                                actor: e.bot_name.clone(),
                                username: e.bot_name.clone(),
                                roles: vec![WORKLOAD_ISSUER_ROLE.into()],
                                traits: Default::default(),
                                cluster: state.cluster.clone(),
                                ttl: Duration::from_secs(900),
                                expires: Some(until),
                                renewable: false,
                                bot_name: None,
                                pinned_ip: None,
                                route_to_app: None,
                                route_to_database: None,
                                route_to_cluster: None,
                                bot_instance: None,
                                generation: None,
                                host_binding: None,
                                mfa_verified: false,
                                checks: checks.clone(),
                            },
                            &input.csr_pem,
                        )
                        .await?;
                    state.ca.operation_status(&operation, &e.bot_name).await?
                }
                Err(e) => return Err(e),
            };
            if status.state != CaOperationState::Committed || status.release_ref.is_none() {
                return Err(deny());
            }
            let cert_pem = status.public_certificate.ok_or_else(deny)?;
            let expires_at = status.expires.ok_or_else(deny)?;
            let child = pw_identity::certificate_fingerprint(&pw_ca::pem_to_der(&cert_pem)?);
            let child_key = format!("/workload/issuer-children/{child}");
            let (_, mut final_checks) = live(&state, &grant.binding, &grant.pod).await?;
            final_checks.add_conditions(checks);
            final_checks.add_conditions(status.release_checks);
            let idx = publish(
                &state,
                final_checks.clone(),
                Item::new(child_key, operation.as_bytes().to_vec()),
                &operation,
                "child",
                expires_at,
            )
            .await?;
            if idx.value != operation.as_bytes() {
                return Err(deny());
            }
            final_checks.add_conditions(vec![rev(&idx)]);
            final_checks
                .commit(|checks| async move {
                    state.backend.watermark(&checks).await?;
                    if expires_at <= SystemTime::now() {
                        return Err(deny());
                    }
                    Ok(DelegateResponse {
                        cert_pem,
                        expires_at,
                    })
                })
                .await
        })
        .await?;
    Ok(Json(response))
}

/// Trusted agent's observation of the kernel peer. Only the issuer child may vouch for it;
/// the WI06 transport must not decode this field from a Workload API consumer request.
pub struct WorkloadIssue<'a> {
    pub operation: &'a str,
    pub query: &'a IssuanceQuery,
    pub assertion: &'a str,
    pub local_peer_uid: u32,
    pub format: Format<'a>,
    pub requested_expiry: SystemTime,
}
pub enum Format<'a> {
    X509 { csr: &'a str },
    Jwt { audiences: &'a [String] },
}
pub(super) struct ChildAdmission {
    enrollment: EnrollmentSnapshot,
    operation: String,
    pub checks: AdmissionChecks,
    pub until: SystemTime,
}
impl ChildAdmission {
    pub(super) fn binding(&self) -> &str {
        &self.enrollment.binding
    }

    pub(super) fn observer_id(&self) -> &str {
        &self.enrollment.instance_id
    }
    pub(super) fn verify_assertion(
        &self,
        profile: &pw_join::K8sBotProfile,
        assertion: &str,
        now: SystemTime,
    ) -> Result<SystemTime> {
        let proof = profile.verify_issue(assertion, now)?;
        if proof.pod_uid() != self.enrollment.pod_uid
            || proof.service_account_uid() != self.enrollment.service_account_uid
            || proof.namespace() != self.enrollment.namespace
            || proof.service_account() != self.enrollment.service_account
        {
            return Err(deny());
        }
        Ok(proof.expires_at())
    }
}

fn earliest<const N: usize>(first: SystemTime, limits: [SystemTime; N]) -> SystemTime {
    limits.into_iter().fold(first, SystemTime::min)
}

fn profile_deadline(
    now: SystemTime,
    format: &Format<'_>,
    definition_ttl: u64,
) -> Result<SystemTime> {
    let ceiling = match format {
        Format::X509 { .. } => 900,
        Format::Jwt { .. } => 300,
    };
    now.checked_add(Duration::from_secs(definition_ttl.min(ceiling)))
        .ok_or_else(deny)
}

// Both credential formats express expiry at whole-second precision. Fence the stored
// response at that same instant, never round up beyond authority or replay an expired SVID.
fn wire_deadline(now: SystemTime, deadline: SystemTime) -> Result<SystemTime> {
    let seconds = deadline
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| deny())?
        .as_secs();
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .filter(|t| *t > now)
        .ok_or_else(deny)
}

pub(super) async fn admit_child(state: &AuthState, child: &AuthContext) -> Result<ChildAdmission> {
    let cert = child.certificate().ok_or_else(deny)?;
    if cert.renewable
        || cert.identity.roles != [WORKLOAD_ISSUER_ROLE]
        || cert.cluster != state.cluster
        || child.expires_at() <= SystemTime::now()
    {
        return Err(deny());
    }
    let fp = child.certificate_fingerprint().ok_or_else(deny)?;
    let origin = credential_origin(state.backend.as_ref(), state.audit.as_ref(), fp).await?;
    let operation = &origin.operation_id;
    let idx = accepted(
        state,
        &format!("/workload/issuer-children/{fp}"),
        operation,
        "child",
    )
    .await?;
    if idx.value != operation.as_bytes() {
        return Err(deny());
    }
    let reserve = accepted(
        state,
        &format!("/workload/delegations/{operation}"),
        operation,
        "reserve",
    )
    .await?;
    let grant: Grant = decode(&reserve)?;
    let (e, mut guards) = live(state, &grant.binding, &grant.pod).await?;
    let parent = credential_origin(
        state.backend.as_ref(),
        state.audit.as_ref(),
        &grant.parent_fingerprint,
    )
    .await?;
    if parent.operation_id != grant.parent
        || e.ca_operation != grant.parent
        || e.generation != grant.generation
        || e.instance_id != grant.instance
        || e.role != grant.role
        || e.bot_name != grant.bot
        || cert.identity.username != e.bot_name
    {
        return Err(deny());
    }
    guards.add_conditions(grant.checks);
    guards.add_conditions(origin.authority_conditions());
    guards.add_conditions(parent.authority_conditions());
    guards.add_conditions(vec![rev(&idx), rev(&reserve)]);
    let until = earliest(
        origin.expires,
        [
            grant.until,
            parent.expires,
            child.expires_at(),
            child.source_expires_at(),
            e.expires_at,
        ],
    );
    if until <= SystemTime::now() {
        return Err(deny());
    }
    Ok(ChildAdmission {
        enrollment: e,
        operation: origin.operation_id,
        checks: guards,
        until,
    })
}

#[cfg(test)]
pub(super) async fn issue<F>(
    state: &AuthState,
    child: &AuthContext,
    input: WorkloadIssue<'_>,
    signer: &ActiveSigner,
    sign: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[&pw_rbac::workload::WorkloadIdentityDefinition], SystemTime) -> Result<Vec<u8>>,
{
    let fingerprint = child.certificate_fingerprint().ok_or_else(deny)?;
    let release_operation = issue_operation(fingerprint, input.operation)?;
    issue_with_release_operation(state, child, input, signer, sign, &release_operation).await
}

pub(crate) async fn issue_with_release_operation<F>(
    state: &AuthState,
    child: &AuthContext,
    input: WorkloadIssue<'_>,
    signer: &ActiveSigner,
    sign: F,
    release_operation: &str,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[&pw_rbac::workload::WorkloadIdentityDefinition], SystemTime) -> Result<Vec<u8>>,
{
    request_id(input.operation)?;
    if input.local_peer_uid == 0 {
        return Err(deny());
    }
    let fp = child.certificate_fingerprint().ok_or_else(deny)?;
    let admission_error = |error: &Error| failure_diagnostic(release_operation, "admission", error);
    let policy_error =
        |error: &Error| failure_diagnostic(release_operation, "policy_lookup", error);
    let ChildAdmission {
        enrollment: e,
        operation,
        checks: mut guards,
        until: child_until,
    } = admit_child(state, child)
        .await
        .inspect_err(admission_error)?;
    let now = SystemTime::now();
    let profile =
        workload_enrollment::profile_for_binding(state, &e.binding).inspect_err(admission_error)?;
    let proof = profile
        .verify_issue(input.assertion, now)
        .inspect_err(admission_error)?;
    if proof.pod_uid() != e.pod_uid
        || proof.service_account_uid() != e.service_account_uid
        || proof.namespace() != e.namespace
        || proof.service_account() != e.service_account
    {
        return Err(deny());
    }
    let domain = state.workload_trust_domain.as_deref().ok_or_else(deny)?;
    let (rows, query) = match input.query {
        IssuanceQuery::Named(n) => (
            vec![registry::load(state.backend.as_ref(), n, domain)
                .await
                .map_err(|e| match e {
                    Error::NotFound(_) => deny(),
                    other => other,
                })
                .inspect_err(policy_error)?],
            canonical_digest(&("named", n)).inspect_err(policy_error)?,
        ),
        IssuanceQuery::Labels(l) => {
            let (v, c) = registry::list(state.backend.as_ref(), domain)
                .await
                .inspect_err(policy_error)?;
            guards.add_conditions(vec![c]);
            (
                v,
                canonical_digest(&("labels", l)).inspect_err(policy_error)?,
            )
        }
    };
    let mut definitions = Vec::with_capacity(rows.len());
    let mut versions = std::collections::BTreeMap::new();
    for row in rows {
        versions.insert(
            row.definition.metadata.name.clone(),
            (row.revision, row.checks),
        );
        definitions.push(row.definition);
    }
    let roles = state
        .roles
        .authority(std::slice::from_ref(&e.role))
        .await
        .inspect_err(policy_error)?;
    guards.extend(roles.checks);
    let mut id = child.identity().clone();
    id.roles = vec![e.role.clone()];
    let roles = roles.roles.into_iter().map(|(k, v)| (k, v.role)).collect();
    let selected = authorize_and_select(
        &definitions,
        &roles,
        &id,
        &e.role,
        input.query,
        &WorkloadRecipient {
            kubernetes: KubernetesRecipient {
                issuer_profile: e.issuer_profile,
                namespace: e.namespace,
                service_account: e.service_account,
            },
            unix_uid: input.local_peer_uid,
        },
    )
    .inspect_err(|error| failure_diagnostic(release_operation, "authorization", error))?;
    let mut until = earliest(
        input.requested_expiry,
        [child_until, proof.expires_at(), signer.not_after()],
    );
    let (purpose, material) = match &input.format {
        Format::X509 { csr } => ("x509", workload_csr_fingerprint(csr)?),
        Format::Jwt { audiences } => {
            if audiences.is_empty() || audiences.windows(2).any(|w| w[0] >= w[1]) {
                return Err(Error::bad_parameter(
                    "JWT audiences must be nonempty, sorted and unique",
                ));
            }
            ("jwt", canonical_digest(audiences)?)
        }
    };
    let mut revisions = Vec::new();
    for d in &selected {
        let (r, conditions) = versions.remove(&d.metadata.name).ok_or_else(deny)?;
        revisions.push((&d.metadata.name, r));
        guards.add_conditions(conditions);
        let cap = match &input.format {
            Format::X509 { .. } => d.spec.x509.as_ref().ok_or_else(deny)?.max_ttl,
            Format::Jwt { audiences } => {
                let p = d.spec.jwt.as_ref().ok_or_else(deny)?;
                if !audiences.iter().all(|a| p.audiences.contains(a)) {
                    return Err(deny());
                }
                p.max_ttl
            }
        };
        until = until.min(profile_deadline(now, &input.format, cap)?);
    }
    let until = wire_deadline(now, until)?;
    guards.add_conditions(signer.authority_conditions().to_vec());
    let digest = canonical_digest(&(
        fp,
        operation,
        input.operation,
        query,
        revisions,
        purpose,
        material,
        proof.fingerprint(),
        input.local_peer_uid,
        input.requested_expiry,
        domain,
        signer.revision(),
    ))?;
    let mut signing_failed = false;
    pw_credentials::release_workload(
        pw_credentials::WorkloadRelease {
            backend: state.backend.as_ref(),
            audit: state.audit.as_ref(),
            encryptor: signer.encryptor(),
            operation: release_operation,
            digest: &digest,
            guards,
            expires: until,
        },
        |until| {
            sign(&selected, until).inspect_err(|error| {
                signing_failed = true;
                failure_diagnostic(release_operation, "signing", error);
            })
        },
    )
    .await
    .inspect_err(|error| {
        if !signing_failed {
            failure_diagnostic(release_operation, "release", error);
        }
    })
}

#[cfg(test)]
mod lifetimes {
    use super::*;

    #[test]
    fn shortest_live_authority_wins_at_wire_precision() -> Result<()> {
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(1_500);
        let long = now + Duration::from_secs(3600);
        let short = now + Duration::from_secs(10);
        // origin, grant, parent, child, source, enrollment, request, evidence, signer
        for index in 0..9 {
            let mut t = [long; 9];
            t[index] = short;
            let child = earliest(t[0], [t[1], t[2], t[3], t[4], t[5]]);
            assert_eq!(
                wire_deadline(now, earliest(t[6], [child, t[7], t[8]]))?,
                SystemTime::UNIX_EPOCH + Duration::from_secs(11)
            );
        }
        for (format, max) in [
            (Format::Jwt { audiences: &[] }, 300),
            (Format::X509 { csr: "" }, 900),
        ] {
            assert_eq!(profile_deadline(now, &format, 10)?, short);
            assert_eq!(
                profile_deadline(now, &format, 3600)?,
                now + Duration::from_secs(max)
            );
        }
        assert!(wire_deadline(now, now + Duration::from_millis(499)).is_err());
        assert!(wire_deadline(now, now).is_err());
        Ok(())
    }
}
