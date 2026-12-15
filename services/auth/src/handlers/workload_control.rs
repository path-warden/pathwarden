//! Local CA administrators only; issuer children and impersonated credentials cannot change trust.
use super::*;
use pw_ca::workload::Purpose as Signer;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Control {
    Register {
        purpose: Signer,
        binding: String,
        instance_id: String,
    },
    RemoveObserver {
        purpose: Signer,
        instance_id: String,
        revision: String,
    },
    Status {
        purpose: Signer,
    },
    Publish {
        purpose: Signer,
        rotation: String,
    },
    Switch {
        purpose: Signer,
        rotation: String,
    },
    Retire {
        purpose: Signer,
        rotation: String,
    },
    Distrust {
        purpose: Signer,
    },
    Drain,
    /// Must be supplied from an independently retained operator checkpoint, not from the restore itself.
    Resume {
        drain_revision: String,
        drain_operation: String,
        checkpoint: pw_backend::ChangeCursor,
        bundle_sha256: String,
    },
}
fn purpose_name(p: Signer) -> &'static str {
    match p {
        Signer::X509 => "x509",
        Signer::Jwt => "jwt",
    }
}
fn condition(row: &Item) -> Condition {
    Condition::Revision {
        key: row.key.clone(),
        revision: row.revision.clone(),
    }
}
fn digest(bundle: &Value) -> pw_errs::Result<String> {
    Ok(hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(bundle).map_err(|_| Error::internal("encode public workload bundle"))?,
    )))
}

pub(crate) async fn apply(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Json(input): Json<Control>,
) -> ApiResult<Value> {
    let state = &*state;
    let domain = state
        .workload_trust_domain
        .as_deref()
        .ok_or_else(|| Error::not_found("workload issuer is disabled"))?;
    let mut admin = require_admin_for(
        state,
        &req,
        pw_rbac::ResourceKind::CertAuthority,
        if matches!(input, Control::Status { .. }) {
            pw_rbac::Action::Read
        } else {
            pw_rbac::Action::Write
        },
    )
    .await?;
    let context = req.context()?;
    let cert = context
        .certificate()
        .ok_or_else(|| Error::access_denied("administrator certificate required"))?;
    if cert.renewable
        || cert.cluster != state.cluster
        || cert.bot_name.is_some()
        || cert.bot_instance.is_some()
        || cert.host_binding.is_some()
        || cert.route_to_cluster.is_some()
        || cert.route_to_app.is_some()
        || cert.route_to_database.is_some()
    {
        return Err(Error::access_denied("unscoped local administrator required").into());
    }
    let origin = pw_ca::credential_origin(
        state.backend.as_ref(),
        state.audit.as_ref(),
        context
            .certificate_fingerprint()
            .ok_or_else(|| Error::unauthenticated("missing administrator certificate"))?,
    )
    .await?;
    admin.checks.add_conditions(origin.authority_conditions());
    admin.checks.add_conditions(vec![Condition::Absent {
        key: pw_credentials::derivation_key(&origin.operation_id),
    }]);
    let actor = &admin.identity.username;
    let op = audit_operation_id(&req, actor, "workload_control")?;
    let body = admin
        .checks
        .commit(|checks| apply_checked(state, domain, actor, op, input, checks))
        .await?;
    Ok(Json(body))
}

async fn apply_checked(
    state: &AuthState,
    domain: &str,
    actor: &str,
    op: String,
    input: Control,
    mut checks: Vec<Condition>,
) -> pw_errs::Result<Value> {
    let ca = &state.ca;
    let drain_key = format!("/workload/control/{domain}/drain");
    let mut writes = Vec::new();
    let kind = match input {
        Control::Status { purpose } => {
            let (bundle, view) = ca.workload_bundle_guarded(domain).await?;
            checks.extend(view);
            let status = ca.workload_rotation_status(domain, purpose).await?;
            let bundle_sha256 = digest(&bundle)?;
            let (drain, operation) =
                match state.backend.get(&drain_key).await {
                    Ok(row) => {
                        checks.push(condition(&row));
                        (
                            Some(row.revision),
                            Some(String::from_utf8(row.value).map_err(|_| {
                                Error::history_unavailable("invalid drain operation")
                            })?),
                        )
                    }
                    Err(Error::NotFound(_)) => {
                        checks.push(Condition::Absent { key: drain_key });
                        (None, None)
                    }
                    Err(e) => return Err(e),
                };
            let mark = state.backend.watermark(&checks).await?;
            return Ok(
                json!({"status":status,"domain":domain,"drain_revision":drain,"drain_operation":operation,"checkpoint":mark.cursor,"bundle_sha256":bundle_sha256}),
            );
        }
        Control::Publish { rotation, .. }
        | Control::Switch { rotation, .. }
        | Control::Retire { rotation, .. }
            if pw_rbac::workload::validate_name(&rotation).is_err() =>
        {
            return Err(Error::bad_parameter("invalid rotation identifier"))
        }
        Control::Publish { purpose, rotation } => {
            return Ok(json!(
                ca.publish_workload_rotation(domain, purpose, &rotation, actor, checks)
                    .await?
            ))
        }
        Control::Switch { purpose, rotation } => {
            return Ok(json!(
                ca.switch_workload_rotation(domain, purpose, &rotation, actor, checks)
                    .await?
            ))
        }
        Control::Retire { purpose, rotation } => {
            return Ok(json!(
                ca.retire_workload_rotation(domain, purpose, &rotation, actor, checks)
                    .await?
            ))
        }
        Control::Distrust { purpose } => {
            return Ok(json!(
                ca.emergency_fence_workload_signer(domain, purpose, actor, checks)
                    .await?
            ))
        }
        Control::Register {
            purpose,
            binding,
            instance_id,
        } => {
            pw_rbac::workload::validate_name(&instance_id)?;
            let profile = state
                .workload_bot_profiles
                .get(&binding)
                .filter(|profile| profile.name == binding)
                .ok_or_else(|| Error::not_found("workload enrollment disabled"))?;
            checks.push(profile.authority_condition().await?);
            let instance = state
                .backend
                .get(&bot_instance_key(profile.bot_name(), &instance_id))
                .await?;
            checks.push(condition(&instance));
            let purpose = purpose_name(purpose);
            let key = format!("/workload/observers/{domain}/{purpose}/{instance_id}");
            checks.push(Condition::Absent { key: key.clone() });
            writes.push(Mutation::Put(Item::new(key, instance_id.into_bytes())));
            writes.push(Mutation::Put(Item::new(
                format!("/workload/observer_sets/{domain}/{purpose}"),
                Vec::new(),
            )));
            "workload.observer_registered"
        }
        Control::RemoveObserver {
            purpose,
            instance_id,
            revision,
        } => {
            pw_rbac::workload::validate_name(&instance_id)?;
            let purpose = purpose_name(purpose);
            let key = format!("/workload/observers/{domain}/{purpose}/{instance_id}");
            writes.push(Mutation::Delete {
                key,
                expected_revision: Some(revision),
            });
            writes.push(Mutation::Put(Item::new(
                format!("/workload/observer_sets/{domain}/{purpose}"),
                Vec::new(),
            )));
            "workload.observer_removed"
        }
        Control::Drain => {
            checks.push(Condition::Absent {
                key: drain_key.clone(),
            });
            writes.push(Mutation::Put(Item::new(drain_key, op.as_bytes().to_vec())));
            "workload.drain"
        }
        Control::Resume {
            drain_revision,
            drain_operation,
            checkpoint,
            bundle_sha256,
        } => {
            if !state.workload_issuer_requested {
                return Err(Error::access_denied(
                    "local workload issuer configuration is disabled",
                ));
            }
            let choice_key = "/workload_identity/enabled";
            let choice = state.backend.get(choice_key).await?;
            if choice.value != br#""active""# && choice.value != br#""suspended""# {
                return Err(Error::history_unavailable(
                    "workload issuer is not suspended with a resumable authority",
                ));
            }
            let drain = state.backend.get(&drain_key).await?;
            let (bundle, view) = ca.workload_bundle_guarded(domain).await?;
            checks.extend(view);
            checks.push(condition(&choice));
            checks.push(condition(&drain));
            if drain.revision != drain_revision
                || drain.value != drain_operation.as_bytes()
                || !state
                    .backend
                    .watermark(&checks)
                    .await?
                    .cursor
                    .has_reached(checkpoint)
                || digest(&bundle)? != bundle_sha256
            {
                return Err(Error::history_unavailable("cannot establish current workload authority; keep fenced, replace trust and re-enroll"));
            }
            writes.push(Mutation::Put(Item::new(
                choice_key,
                br#""active""#.to_vec(),
            )));
            writes.push(Mutation::Delete {
                key: drain_key,
                expected_revision: None,
            });
            "workload.resume"
        }
    };
    let event = AuditEvent::new(kind)
        .with("actor", actor)
        .with("domain", domain)
        .for_operation(&op, "commit");
    let receipt = state
        .audit
        .commit(
            AuditIntent::new(event, checks, None),
            Batch {
                operation_id: op,
                checks: vec![],
                writes,
            },
        )
        .await?;
    Ok(json!({"revision":receipt.committed_revision}))
}
