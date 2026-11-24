//! Offboarding never deletes a provider object. Keep the enrollment tombstone and the
//! exact-edge journal until the existing delivery engine can attest to withdrawal.
use super::{
    assignment::{self, Desired, Edge, Phase, Run, Writers},
    governance::Governance,
    Integration, IntegrationMode, Lifecycle, Prerequisites, Privilege, RevisionTarget,
};
use pw_audit::{AuditEvent, AuditIntent};
use pw_backend::{authority::AdmissionChecks, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_okta_client::catalog::Kind;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status {
        #[serde(default)]
        details: bool,
    },
    Pause,
    Drain {
        kind: Kind,
        id: String,
        upstream_id: String,
    },
    Disable,
    Reenroll {
        org_id: String,
        org_origin: String,
        workforce_app_id: String,
    },
}

#[derive(Default)]
struct Inventory {
    pending: usize,
    confirmed_drained: usize,
    oldest_since: Option<u64>,
    unknown_age: bool,
    details: Vec<Value>,
    checks: Vec<Condition>,
}

// Pause fences all creators of new edge keys. While paused and disabled the key set
// cannot grow; per-item predicates then suffice to serialize terminal cleanup.
async fn inventory(ctx: &Governance<'_>, details: bool) -> Result<Inventory> {
    let mut out = Inventory::default();
    for domain in ["app-edges", "group-edges"] {
        let prefix = ctx.physical(ctx.key(domain, ""))?;
        let end = format!("{prefix}\u{7f}"); // suffixes are lowercase hex
        for item in ctx.backend.get_range(&prefix, &end, 0).await? {
            let edge: Edge = ctx.accepted_item(&item).await?;
            if ctx.physical(assignment::key(ctx, &edge.kind, &edge.id, &edge.user))? != item.key {
                return Err(Error::access_denied("assignment identity mismatch"));
            }
            out.checks.push(Condition::Revision {
                key: item.key,
                revision: item.revision,
            });
            if edge.phase == Phase::Drained {
                out.confirmed_drained += 1;
                continue;
            }
            out.pending += 1;
            match edge.consented_at {
                Some(time) => {
                    out.oldest_since = Some(out.oldest_since.map_or(time, |old| old.min(time)))
                }
                None => out.unknown_age = true,
            }
            if details {
                out.details.push(json!({"kind": edge.kind, "id": edge.id, "upstream_id": edge.user, "phase": edge.phase}));
            }
        }
    }
    Ok(out)
}

async fn default_guard(ctx: &Governance<'_>) -> Result<Condition> {
    let t = &ctx.target;
    let key = super::default_key(t.cluster);
    match ctx.backend.get(&key).await {
        Ok(item) => {
            let selected = super::accepted_default(ctx.audit, &item, t.cluster).await?;
            if selected.tenant == t.tenant && selected.integration_id == t.integration_id {
                return Err(Error::already_exists(
                    "select a replacement or clear the login default before offboarding",
                ));
            }
            Ok(Condition::Revision {
                key,
                revision: item.revision,
            })
        }
        Err(Error::NotFound(_)) => Ok(Condition::Absent { key }),
        Err(err) => Err(err),
    }
}

/// Retire only the accepted connector published for this enrollment. Independent
/// registry entries are not lifecycle resources, even if their names coincide.
async fn owned_connector(ctx: &Governance<'_>, e: &Integration) -> Result<Option<Mutation>> {
    let key = format!("{}{}", pw_sso::registry::SSO_CONNECTOR_PREFIX, e.integration_id);
    let item = match ctx.backend.get(&key).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let connector: pw_sso::registry::StoredConnector = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("unrecognized connector envelope"))?;
    if connector.managed_owner.as_deref() != Some(&super::key(&e.cluster, &e.tenant, &e.integration_id)) {
        return Ok(None);
    }
    if connector.resource.name != e.integration_id || Some(connector.resource.revision) != e.active_revision ||
        ctx.audit.check_release(&connector.release_ref).await?.committed_revision != item.revision {
        return Err(Error::access_denied("connector publication does not match enrollment"));
    }
    Ok(Some(Mutation::Delete { key, expected_revision: Some(item.revision) }))
}

async fn transition(
    ctx: &Governance<'_>,
    e: &mut Integration,
    mut admission: AdmissionChecks,
    event: &'static str,
    retire: Option<Mutation>,
) -> Result<()> {
    admission.add_conditions(vec![default_guard(ctx).await?]);
    e.revision = e
        .revision
        .checked_add(1)
        .ok_or_else(|| Error::internal("enrollment revision exhausted"))?;
    e.validate()?;
    let id = crate::random_token()?;
    let ev = AuditEvent::new(event)
        .with("actor", ctx.actor())
        .with("cluster", &e.cluster)
        .with("tenant", &e.tenant)
        .with("integration", &e.integration_id)
        .with("generation", e.generation.to_string())
        .with("revision", e.revision.to_string())
        .for_operation(&id, "commit");
    let bytes = serde_json::to_vec(&super::Stored {
        integration: e.clone(),
        release: ev.release_ref(),
    })
    .map_err(|_| Error::internal("encode lifecycle transition"))?;
    let key = super::key(&e.cluster, &e.tenant, &e.integration_id);
    let mut writes = vec![Mutation::Put(Item::new(key, bytes))];
    writes.extend(retire);
    admission
        .commit(|checks| async move {
            ctx.audit
                .commit(
                    AuditIntent::new(ev, checks.clone(), None),
                    Batch {
                        operation_id: format!("{id}:state"),
                        checks,
                        writes,
                    },
                )
                .await?;
            Ok(())
        })
        .await
}

async fn status(
    ctx: &Governance<'_>,
    e: &Integration,
    mut checks: AdmissionChecks,
    writers: &Writers,
    details: bool,
) -> Result<Value> {
    if details {
        checks.extend(ctx.lifecycle_admit(Privilege::ViewPersonalData).await?.1);
    }
    let i = inventory(ctx, details).await?;
    let subjects = super::identity::SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?
        .list(&e.cluster, &e.tenant, &e.integration_id)
        .await?;
    let local_active = subjects
        .iter()
        .filter(|s| s.disposition == super::identity::SubjectDisposition::Active)
        .count();
    ctx.verify(checks, i.checks).await?;
    let writer = writers.for_enrollment(e).is_ok();
    let (state, next) = match e.lifecycle {
        Lifecycle::Active if !e.enabled => ("enrolled", "prove and publish a fresh login candidate"),
        Lifecycle::Active => ("active", "unassign intended workforce users, reconcile local denial, clear the login default, then pause"),
        Lifecycle::Paused if local_active != 0 => ("paused", "repeat pause at the current revision to complete local credential denial"),
        Lifecycle::Paused if i.pending != 0 && !writer => ("paused", "restore the scoped writer for readback; do not discard pending obligations"),
        Lifecycle::Paused if i.pending != 0 => ("paused", "drain each exact obligation and independently confirm the direct assignment is absent"),
        Lifecycle::Paused => ("paused", "disable the enrollment; independent connectors and lists will be retained"),
        Lifecycle::Disabled => ("disabled", "remove deployment credentials or explicitly re-enroll the same organization and app"),
    };
    let mut result = json!({"state":state,"revision":e.revision,"generation":e.generation,"mode":e.mode,"tenant":e.tenant,"integration_id":e.integration_id,"org_id":e.org_id,"active_revision":e.active_revision,
        "local_active_subjects":local_active,"retained_subjects":subjects.len(),"pending":i.pending,"drained":i.confirmed_drained,"oldest_obligation_since":if i.unknown_age {None} else {i.oldest_since},"writer_registered":writer,"next_action":next,
        "retained":["immutable subject identities","independent connectors and lists","prior receipts"],"deletes_upstream_objects":false});
    if details {
        result["obligations"] = Value::Array(i.details);
    }
    Ok(result)
}

pub async fn command(ctx: &Governance<'_>, writers: &Writers, input: Value) -> Result<Value> {
    let cmd: Command = serde_json::from_value(input)
        .map_err(|_| Error::bad_parameter("invalid lifecycle command"))?;
    let privilege = if matches!(cmd, Command::Status { .. }) {
        Privilege::Test
    } else {
        Privilege::Cleanup
    };
    let (mut e, mut checks) = ctx.lifecycle_admit(privilege).await?;
    match cmd {
        Command::Status { details } => return status(ctx, &e, checks, writers, details).await,
        Command::Pause if e.lifecycle == Lifecycle::Active => {
            e.lifecycle = Lifecycle::Paused;
            e.enabled = false;
            transition(ctx, &mut e, checks, "okta.lifecycle.paused", None).await?;
        }
        // The enrollment fence commits before per-subject credential cutoffs. A lost
        // response or crash can resume that restrictive pass at the paused revision.
        Command::Pause if e.lifecycle == Lifecycle::Paused => (),
        Command::Drain {
            kind,
            id,
            upstream_id,
        } if e.lifecycle == Lifecycle::Paused => {
            if !super::governance::writes::identifier(&id)
                || !super::governance::writes::identifier(&upstream_id)
            {
                return Err(Error::bad_parameter("exact target and subject required"));
            }
            let (edge, fence) = ctx
                .load::<Edge>(&assignment::key(ctx, &kind, &id, &upstream_id))
                .await?;
            let edge = edge
                .filter(|edge| edge.kind == kind && edge.id == id && edge.user == upstream_id)
                .ok_or_else(|| Error::access_denied("no accepted obligation"))?;
            let delivery = Run {
                writer: writers.for_enrollment(&e)?,
                enrollment: &e,
                edge,
                fence,
                checks,
                desired: Desired {
                    same_decision: false,
                    fresh_until: 0,
                },
            }
            .deliver(ctx, super::governance::writes::clock)
            .await?;
            let (e, checks) = ctx.lifecycle_admit(privilege).await?;
            let mut result = status(ctx, &e, checks, writers, false).await?;
            result["delivery"] = json!(delivery);
            return Ok(result);
        }
        Command::Disable if e.lifecycle == Lifecycle::Paused => {
            let i = inventory(ctx, false).await?;
            if i.pending != 0 {
                return Err(Error::already_exists(
                    "unresolved assignments: drain and confirm before disabling",
                ));
            }
            checks.add_conditions(i.checks);
            super::identity::SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?
                .deny_paused(ctx)
                .await?;
            let retire = owned_connector(ctx, &e).await?;
            e.lifecycle = Lifecycle::Disabled;
            e.candidate_revision = None;
            e.active_revision = None;
            e.mode = IntegrationMode::LoginOnly;
            e.prerequisites = Prerequisites::default();
            e.reader_credential_ref = None;
            e.writer_credential_ref = None;
            transition(ctx, &mut e, checks, "okta.lifecycle.disabled", retire).await?;
        }
        Command::Reenroll {
            org_id,
            org_origin,
            workforce_app_id,
        } if e.lifecycle == Lifecycle::Disabled => {
            checks.extend(ctx.lifecycle_admit(Privilege::Publish).await?.1);
            if (
                e.org_id.as_str(),
                e.org_origin.as_str(),
                e.workforce_app_id.as_str(),
            ) != (&org_id, &org_origin, &workforce_app_id)
            {
                return Err(Error::access_denied(
                    "re-enrollment requires the retained organization and workforce app",
                ));
            }
            let i = inventory(ctx, false).await?;
            if i.pending != 0 {
                return Err(Error::already_exists("prior obligations remain"));
            }
            checks.add_conditions(i.checks);
            e.lifecycle = Lifecycle::Active;
            e.generation = e
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::internal("generation exhausted"))?;
            transition(ctx, &mut e, checks, "okta.lifecycle.reenrolled", None).await?;
        }
        _ => {
            return Err(Error::already_exists(
                "operation not permitted in this lifecycle state; inspect status",
            ))
        }
    }
    let next = Governance::new(
        ctx.backend,
        ctx.audit,
        ctx.authority,
        RevisionTarget {
            expected_revision: e.revision,
            ..ctx.target
        },
    );
    if e.lifecycle == Lifecycle::Paused {
        super::identity::SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?
            .deny_paused(&next)
            .await?;
    }
    let (accepted, checks) = next.lifecycle_admit(privilege).await?;
    status(&next, &accepted, checks, writers, false).await
}
