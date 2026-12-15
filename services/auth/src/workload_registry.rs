//! Definition administration only. Nothing in this registry signs or releases credentials.
use crate::dto::ApiError;
use crate::handlers::{audit_operation_id, authed_identity, certificate_checks, AuthRequest};
use crate::AuthState;
use axum::{
    extract::{Path, State},
    Json,
};
use http::StatusCode;
use pw_audit::{AuditEvent, AuditIntent};
use pw_authclient::workload::{DeleteDefinition, ReplaceDefinition, StoredDefinition};
use pw_backend::{authority::AdmissionChecks, Batch, Condition, Item, Mutation};
use pw_errs::Error;
use pw_identity::CertIdentity;
use pw_rbac::{
    workload::{
        registry::{index, key, CATALOG, END, PREFIX},
        validate_name, WorkloadIdentityDefinition,
    },
    Action, Labels, ResourceKind, RoleAuthority,
};
use std::sync::Arc;

const KIND: ResourceKind = ResourceKind::WorkloadIdentity;
fn hidden() -> Error {
    Error::not_found("workload identity not available")
}
fn enabled(state: &AuthState) -> Result<&str, Error> {
    state
        .workload_trust_domain
        .as_deref()
        .ok_or_else(|| Error::not_found("workload registry disabled"))
}
fn parse(item: &Item) -> Result<WorkloadIdentityDefinition, Error> {
    serde_json::from_slice(&item.value)
        .map_err(|_| Error::internal("invalid stored workload definition"))
}
fn encode(definition: &WorkloadIdentityDefinition) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(definition)
        .map_err(|_| Error::internal("workload definition encoding failed"))
}
fn revision(item: &Item) -> Condition {
    Condition::Revision {
        key: item.key.clone(),
        revision: item.revision.clone(),
    }
}
fn permits(
    catalog: &RoleAuthority,
    cert: &CertIdentity,
    action: Action,
    labels: &Labels,
) -> Result<bool, Error> {
    match catalog.requires_step_up(&cert.identity, KIND, action, labels) {
        Ok(step_up) => Ok(!step_up),
        Err(Error::AccessDenied(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Decode once, check read and list on each returned row, and guard the response against a
/// concurrent relabel, role change or lock. The issuance selection limit does not apply here.
pub async fn list(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
) -> Result<Json<Vec<StoredDefinition>>, ApiError> {
    enabled(&state)?;
    let cert = authed_identity(&state, &req).await?;
    let catalog = state.roles.authority(&cert.identity.roles).await?;
    if !catalog.roles.values().any(|r| {
        r.role
            .allow
            .iter()
            .any(|rule| rule.resources.contains(&KIND) && rule.actions.contains(&Action::List))
    }) {
        return Err(ApiError(Error::access_denied(
            "workload list permission required",
        )));
    }
    let mut checks = certificate_checks(&state, cert).await?;
    let mut visible = Vec::new();
    for item in state.backend.get_range(PREFIX, END, 0).await? {
        let definition = parse(&item)?;
        if permits(&catalog, cert, Action::List, &definition.metadata.labels)?
            && permits(&catalog, cert, Action::Read, &definition.metadata.labels)?
        {
            checks.add_conditions(vec![revision(&item)]);
            visible.push(StoredDefinition {
                definition,
                revision: item.revision,
            });
        }
    }
    checks.extend(catalog.checks);
    checks
        .commit(|conditions| async move {
            state.backend.watermark(&conditions).await?;
            Ok(Json(visible))
        })
        .await
        .map_err(ApiError)
}

pub async fn get(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Path(name): Path<String>,
) -> Result<Json<StoredDefinition>, ApiError> {
    enabled(&state)?;
    let cert = authed_identity(&state, &req).await?;
    validate_name(&name)?;
    let item = state.backend.get(&key(&name)).await.map_err(|e| match e {
        Error::NotFound(_) => hidden(),
        other => other,
    })?;
    let definition = parse(&item)?;
    let catalog = state.roles.authority(&cert.identity.roles).await?;
    if !permits(&catalog, cert, Action::Read, &definition.metadata.labels)? {
        return Err(ApiError(hidden()));
    }
    let mut checks = certificate_checks(&state, cert).await?;
    checks.extend(catalog.checks);
    checks.add_conditions(vec![revision(&item)]);
    checks
        .commit(|conditions| async move {
            state.backend.watermark(&conditions).await?;
            Ok(Json(StoredDefinition {
                definition,
                revision: item.revision,
            }))
        })
        .await
        .map_err(ApiError)
}

struct Writer<'a> {
    cert: &'a CertIdentity,
    checks: AdmissionChecks,
    catalog: RoleAuthority,
}
impl<'a> Writer<'a> {
    async fn admit(state: &AuthState, req: &'a AuthRequest) -> Result<Self, ApiError> {
        enabled(state)?;
        let cert = authed_identity(state, req).await?;
        if !cert.identity.roles.iter().any(|r| r == "admin")
            || cert.renewable
            || cert.bot_name.is_some()
            || cert.bot_instance.is_some()
            || cert.host_binding.is_some()
            || cert.route_to_app.is_some()
            || cert.route_to_database.is_some()
            || cert.route_to_cluster.is_some()
        {
            return Err(ApiError(Error::access_denied(
                "unscoped local administrator credential required",
            )));
        }
        let fingerprint = req
            .context()?
            .certificate_fingerprint()
            .ok_or_else(|| Error::unauthenticated("local certificate required"))?;
        let origin =
            pw_ca::credential_origin(state.backend.as_ref(), state.audit.as_ref(), fingerprint)
                .await?;
        let mut checks = certificate_checks(state, cert).await?;
        checks.add_conditions(origin.authority_conditions());
        // An impersonated bot certificate deliberately clears its bot fields. Require direct
        // CA issuance; an accepted credential derivation cannot become a registry writer.
        checks.add_conditions(vec![Condition::Absent {
            key: pw_credentials::derivation_key(&origin.operation_id),
        }]);
        let catalog = state.roles.authority(&cert.identity.roles).await?;
        Ok(Self {
            cert,
            checks,
            catalog,
        })
    }
    fn scope(&self, action: Action, labels: &Labels) -> Result<(), Error> {
        if permits(&self.catalog, self.cert, action, labels)? {
            Ok(())
        } else {
            Err(Error::access_denied(
                "workload administration outside authorized scope",
            ))
        }
    }
    async fn publish(
        mut self,
        state: &AuthState,
        req: &AuthRequest,
        kind: &str,
        name: &str,
        mut writes: Vec<Mutation>,
    ) -> Result<String, ApiError> {
        if !state.audit.is_bound_to(state.backend.as_ref()) {
            return Err(ApiError(Error::unavailable(
                "workload registry requires co-located durable audit",
            )));
        }
        let actor = &self.cert.identity.username;
        let op = audit_operation_id(req, actor, kind)?;
        let event = AuditEvent::new(kind)
            .with("actor", actor)
            .with("definition", name)
            .for_operation(&op, "commit");
        // Range-based issuer selection must also fence additions and relabels outside the selected rows.
        writes.push(Mutation::Put(Item::new(CATALOG, Vec::new())));
        self.checks.extend(self.catalog.checks);
        self.checks
            .commit(|conditions| async move {
                let receipt = state
                    .audit
                    .commit(
                        AuditIntent::new(event, conditions, None),
                        Batch {
                            operation_id: op,
                            checks: Vec::new(),
                            writes,
                        },
                    )
                    .await?;
                Ok(receipt.committed_revision)
            })
            .await
            .map_err(ApiError)
    }
}

pub async fn create(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Json(definition): Json<WorkloadIdentityDefinition>,
) -> Result<(StatusCode, Json<StoredDefinition>), ApiError> {
    let mut writer = Writer::admit(&state, &req).await?;
    definition.validate(enabled(&state)?)?;
    writer.scope(Action::Create, &definition.metadata.labels)?;
    let name = &definition.metadata.name;
    let k = key(name);
    let ik = index(&definition.spec.spiffe_id);
    writer.checks.add_conditions(vec![
        Condition::Absent { key: k.clone() },
        Condition::Absent { key: ik.clone() },
    ]);
    let writes = vec![
        Mutation::Put(Item::new(k, encode(&definition)?)),
        Mutation::Put(Item::new(ik, name.as_bytes())),
    ];
    let revision = writer
        .publish(&state, &req, "workload_identity.created", name, writes)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(StoredDefinition {
            definition,
            revision,
        }),
    ))
}

/// Fence the exact resource and index authorized by this request, not a fresh read during commit.
async fn current(
    state: &AuthState,
    writer: &mut Writer<'_>,
    name: &str,
    expected: &str,
    action: Action,
) -> Result<WorkloadIdentityDefinition, ApiError> {
    validate_name(name)?;
    let item = state.backend.get(&key(name)).await?;
    let old = parse(&item)?;
    writer.scope(action, &old.metadata.labels)?;
    if item.revision != expected {
        return Err(ApiError(Error::already_exists(
            "workload definition revision changed",
        )));
    }
    let owner = state.backend.get(&index(&old.spec.spiffe_id)).await?;
    if owner.value != name.as_bytes() {
        return Err(ApiError(Error::unavailable(
            "workload identity ownership index mismatch",
        )));
    }
    writer
        .checks
        .add_conditions(vec![revision(&item), revision(&owner)]);
    Ok(old)
}

pub async fn update(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Path(name): Path<String>,
    Json(input): Json<ReplaceDefinition>,
) -> Result<Json<StoredDefinition>, ApiError> {
    let mut writer = Writer::admit(&state, &req).await?;
    let old = current(
        &state,
        &mut writer,
        &name,
        &input.expected_revision,
        Action::Write,
    )
    .await?;
    let definition = input.definition;
    definition.validate(enabled(&state)?)?;
    if definition.metadata.name != name || definition.spec.spiffe_id != old.spec.spiffe_id {
        return Err(ApiError(Error::bad_parameter(
            "workload name and SPIFFE ID are immutable",
        )));
    }
    writer.scope(Action::Write, &definition.metadata.labels)?;
    let revision = writer
        .publish(
            &state,
            &req,
            "workload_identity.updated",
            &name,
            vec![Mutation::Put(Item::new(key(&name), encode(&definition)?))],
        )
        .await?;
    Ok(Json(StoredDefinition {
        definition,
        revision,
    }))
}

pub async fn delete(
    State(state): State<Arc<AuthState>>,
    req: AuthRequest,
    Path(name): Path<String>,
    Json(input): Json<DeleteDefinition>,
) -> Result<StatusCode, ApiError> {
    let mut writer = Writer::admit(&state, &req).await?;
    let old = current(
        &state,
        &mut writer,
        &name,
        &input.expected_revision,
        Action::Delete,
    )
    .await?;
    let writes = vec![
        Mutation::Delete {
            key: key(&name),
            expected_revision: Some(input.expected_revision),
        },
        Mutation::Delete {
            key: index(&old.spec.spiffe_id),
            expected_revision: None,
        },
    ];
    writer
        .publish(&state, &req, "workload_identity.deleted", &name, writes)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
