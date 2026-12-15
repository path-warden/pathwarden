use crate::{
    dto::ApiError,
    handlers::{authed_identity, certificate_checks, AuthRequest},
    AuthState,
};
use axum::{
    extract::{Path, State},
    Json,
};
use http::StatusCode;
use pw_authclient::workload_svid::{
    WorkloadObserverAck, WorkloadReadiness, WorkloadSnapshot, WorkloadSnapshotRequest,
};
use pw_backend::{Condition, WatchEvent};
use pw_ca::workload::{Purpose, WorkloadRotationPhase};
use pw_errs::Error;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

fn authority_key(key: &str, child_checks: &[Condition]) -> bool {
    // The child's exact lock, subject epoch, account and lineage are in its checks.
    // An unrelated subject's lock or revocation cutoff must not withdraw this socket.
    if child_checks.iter().any(|c| match c {
        Condition::Absent { key: k }
        | Condition::Present { key: k }
        | Condition::Revision { key: k, .. } => k == key,
    }) {
        return true;
    }
    [
        "/workload/identities/",
        "/workload/identity-index/",
        "/workload/identity-catalog",
        "/workload/signers/",
        "/workload/control/",
        "/workload/observers/",
        "/workload/observer_sets/",
        "/workload_identity/",
        "/roles/",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
}

const FRESHNESS_LEASE: Duration = Duration::from_secs(30);
async fn admission(
    state: &AuthState,
    req: &AuthRequest,
) -> pw_errs::Result<(SystemTime, pw_backend::authority::AdmissionChecks)> {
    let context = req.context()?;
    let (until, checks) = if context
        .certificate()
        .is_some_and(|c| c.is_workload_issuer())
    {
        let child = crate::workload_issuer::admit_child(state, context).await?;
        (child.until, child.checks)
    } else {
        let cert = authed_identity(state, req).await.map_err(|error| error.0)?;
        (
            context.expires_at().min(context.source_expires_at()),
            certificate_checks(state, cert).await?,
        )
    };
    if until <= SystemTime::now() {
        return Err(Error::access_denied("workload observer expired"));
    }
    Ok((until, checks))
}

pub(super) async fn snapshot(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Path(domain): Path<String>,
    Json(request): Json<WorkloadSnapshotRequest>,
) -> Result<Json<WorkloadSnapshot>, ApiError> {
    if state.workload_trust_domain.as_deref() != Some(&domain) {
        return Err(Error::access_denied("unknown workload domain").into());
    }
    let child = crate::workload_issuer::admit_child(&state, req.context()?).await?;
    let profile =
        crate::workload_enrollment::profile_for_binding(&state, child.binding()).map_err(ApiError)?;
    let proof_until = child.verify_assertion(profile, &request.assertion_jwt, SystemTime::now())?;
    let until = child.until.min(proof_until);
    let target = state
        .backend
        .watermark(child.checks.conditions())
        .await?
        .cursor;
    let mut cursor = request.after.unwrap_or(target);
    if cursor != target {
        if !target.has_reached(cursor) {
            return Err(
                Error::history_unavailable("workload cursor generation or position lost").into(),
            );
        }
        let mut watch = state.backend.subscribe_after("/", Some(cursor)).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        for _ in 0..512 {
            cursor = match tokio::time::timeout_at(deadline, watch.events.next()).await {
                Ok(Some(WatchEvent::Change(change)))
                    if !authority_key(change.event.key(), child.checks.conditions()) =>
                {
                    change.cursor
                }
                Ok(Some(WatchEvent::Watermark(next))) => next,
                _ => {
                    return Err(Error::history_unavailable(
                        "workload authority changed or watch lost; replace snapshot",
                    )
                    .into())
                }
            };
            if cursor.has_reached(target) {
                break;
            }
        }
        if !cursor.has_reached(target) {
            return Err(Error::history_unavailable(
                "workload watch backlog exceeds freshness bound",
            )
            .into());
        }
    }
    pw_rbac::workload::validate_trust_domain(&domain)?;
    let (bundle, view_checks) = state.ca.workload_bundle_guarded(&domain).await?;
    let x509_status = state
        .ca
        .workload_rotation_status(&domain, Purpose::X509)
        .await?;
    let jwt_status = state
        .ca
        .workload_rotation_status(&domain, Purpose::Jwt)
        .await?;
    let phase = if x509_status.phase == WorkloadRotationPhase::Stable
        && jwt_status.phase == WorkloadRotationPhase::Stable
    {
        "stable"
    } else {
        "published"
    };
    let revision = format!(
        "x509:{}:{:?}:{}:{};jwt:{}:{:?}:{}:{}",
        x509_status.revision,
        x509_status.phase,
        x509_status.next_revision.as_deref().unwrap_or(""),
        x509_status.fence,
        jwt_status.revision,
        jwt_status.phase,
        jwt_status.next_revision.as_deref().unwrap_or(""),
        jwt_status.fence
    );
    let valid_until = until.min(
        SystemTime::now()
            .checked_add(FRESHNESS_LEASE)
            .ok_or_else(|| Error::unavailable("freshness deadline overflow"))?,
    );
    let mut pending_acks = Vec::new();
    for (purpose_name, status) in [("x509", &x509_status), ("jwt", &jwt_status)] {
        if status.phase == WorkloadRotationPhase::Published {
            if let Some(next_revision) = status.next_revision.as_deref() {
                for observer_id in status
                    .pending_observers
                    .iter()
                    .filter(|id| id.as_str() == child.observer_id())
                {
                    pending_acks.push(WorkloadObserverAck {
                        observer_id: observer_id.clone(),
                        purpose: purpose_name.to_owned(),
                        operation_id: status.operation_id.clone(),
                        revision: next_revision.to_owned(),
                        high_water: next_revision.to_owned(),
                        valid_until,
                        bundle: bundle.clone(),
                    });
                }
            }
        }
    }
    let mut checks = child.checks;
    checks.add_conditions(view_checks);
    checks
        .commit(|checks| async move { state.backend.watermark(&checks).await })
        .await?;
    Ok(Json(WorkloadSnapshot {
        domain,
        high_water: revision.clone(),
        operation_id: format!("workload-snapshot:{revision}"),
        revision,
        phase: phase.to_owned(),
        valid_until,
        bundle,
        pending_acks,
        cursor,
    }))
}

pub(super) async fn readiness(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
) -> Result<(StatusCode, Json<WorkloadReadiness>), ApiError> {
    let (auth_until, mut guards) = admission(&state, &req).await?;
    let Some(domain) = state.workload_trust_domain.as_deref() else {
        let backend = &state.backend;
        guards
            .commit(|checks| async move { backend.watermark(&checks).await })
            .await?;
        return Ok((
            StatusCode::OK,
            Json(WorkloadReadiness {
                ready: false,
                revision: None,
                high_water: None,
                signer_not_after: None,
                valid_until: None,
                reason: Some("disabled".into()),
            }),
        ));
    };
    let result = async {
        let x = state
            .ca
            .active_workload_signer(domain, Purpose::X509)
            .await?;
        let j = state
            .ca
            .active_workload_signer(domain, Purpose::Jwt)
            .await?;
        use sha2::Digest as _;
        let (bundle, view) = state.ca.workload_bundle_guarded(domain).await?;
        let revision = hex::encode(sha2::Sha256::digest(
            serde_json::to_vec(&bundle)
                .map_err(|_| Error::internal("encode workload public bundle"))?,
        ));
        guards.add_conditions(view);
        let signer_not_after = x.not_after().min(j.not_after());
        let valid_until = SystemTime::now()
            .checked_add(FRESHNESS_LEASE)
            .ok_or_else(|| Error::unavailable("freshness deadline overflow"))?;
        guards.add_conditions(x.authority_conditions().to_vec());
        guards.add_conditions(j.authority_conditions().to_vec());
        let backend = &state.backend;
        let mark = guards
            .commit(|checks| async move { backend.watermark(&checks).await })
            .await?;
        Ok::<_, pw_errs::Error>((
            revision,
            mark.cursor,
            signer_not_after,
            valid_until.min(auth_until).min(signer_not_after),
        ))
    }
    .await;
    match result {
        Ok((revision, high_water, signer_not_after, valid_until)) => Ok((
            StatusCode::OK,
            Json(WorkloadReadiness {
                ready: true,
                revision: Some(revision),
                high_water: Some(high_water),
                signer_not_after: Some(signer_not_after),
                valid_until: Some(valid_until),
                reason: None,
            }),
        )),
        Err(error) => Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(WorkloadReadiness {
                ready: false,
                revision: None,
                high_water: None,
                signer_not_after: None,
                valid_until: None,
                reason: Some(error.to_string()),
            }),
        )),
    }
}

pub(super) async fn acknowledge(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Json(confirmation): Json<pw_authclient::workload_svid::ObserverConfirmation>,
) -> Result<StatusCode, ApiError> {
    let context = req.context()?;
    if !context
        .certificate()
        .is_some_and(|c| c.is_workload_issuer())
    {
        return Err(Error::access_denied("managed observer requires an issuer child").into());
    }
    let child = crate::workload_issuer::admit_child(&state, context).await?;
    let ack = confirmation.view;
    if ack.observer_id != child.observer_id() {
        return Err(Error::access_denied("unbound observer").into());
    }
    let profile =
        crate::workload_enrollment::profile_for_binding(&state, child.binding()).map_err(ApiError)?;
    let until = child.until.min(child.verify_assertion(
        profile,
        &confirmation.assertion_jwt,
        SystemTime::now(),
    )?);
    let domain = state
        .workload_trust_domain
        .as_deref()
        .ok_or_else(|| Error::access_denied("workload issuer disabled"))?;
    let purpose: Purpose = match ack.purpose.as_str() {
        "x509" => Purpose::X509,
        "jwt" => Purpose::Jwt,
        _ => return Err(Error::bad_parameter("unknown workload rotation purpose").into()),
    };
    let (bundle, view_checks) = state.ca.workload_bundle_guarded(domain).await?;
    let status = state.ca.workload_rotation_status(domain, purpose).await?;
    let expected_revision = status
        .next_revision
        .as_deref()
        .ok_or_else(|| Error::access_denied("nothing pending acknowledgement"))?;
    if ack.operation_id != status.operation_id
        || ack.revision != expected_revision
        || ack.high_water != expected_revision
        || ack.bundle != bundle
    {
        return Err(Error::history_unavailable(
            "observer acknowledgement is not for the current snapshot",
        )
        .into());
    }
    let valid_until = ack.valid_until.min(until).min(
        SystemTime::now()
            .checked_add(FRESHNESS_LEASE)
            .ok_or_else(|| Error::unavailable("freshness deadline overflow"))?,
    );
    if valid_until <= SystemTime::now() {
        return Err(Error::access_denied("observer acknowledgement expired").into());
    }
    let observer_id = child.observer_id().to_owned();
    let registration_key = format!("/workload/observers/{domain}/{}/{observer_id}", ack.purpose);
    let registration = state.backend.get(&registration_key).await?;
    let actor = context
        .certificate_fingerprint()
        .ok_or_else(|| Error::access_denied("observer certificate fingerprint unavailable"))?;
    let mut guards = child.checks;
    guards.add_conditions(view_checks);
    guards.add_conditions(vec![Condition::Revision {
        key: registration.key,
        revision: registration.revision,
    }]);
    guards
        .commit(|checks| {
            state.ca.acknowledge_workload_rotation(
                domain,
                purpose,
                &ack.operation_id,
                pw_ca::workload::ObserverLease {
                    instance_id: &observer_id,
                    actor,
                    valid_until,
                },
                checks,
            )
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
