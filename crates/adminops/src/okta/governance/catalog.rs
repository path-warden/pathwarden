use super::Governance;
use crate::okta::Privilege;
use pw_backend::Condition;
use pw_errs::{Error, Result};
pub use pw_okta_client::catalog::{Basis, Kind, Target};
use pw_okta_client::OktaClient;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Catalog {
    pub version: u64,
    pub observed_at: u64,
    pub targets: Vec<Target>,
}

pub(super) async fn snapshot(ctx: &Governance<'_>) -> Result<(Catalog, Condition)> {
    let (value, condition) = ctx.load(&ctx.key("catalog", "current")).await?;
    Ok((value.unwrap_or_default(), condition))
}

pub async fn refresh(ctx: &Governance<'_>, client: &OktaClient) -> Result<u64> {
    let (enrollment, checks) = ctx.admit(Privilege::Scan).await?;
    if client.enrolled_scope()
        != (
            enrollment.org_origin.as_str(),
            enrollment.workforce_app_id.as_str(),
        )
    {
        return Err(Error::access_denied(
            "reader does not match governance enrollment",
        ));
    }
    let (prior, fence) = snapshot(ctx).await?;
    let version = prior
        .version
        .checked_add(1)
        .ok_or_else(|| Error::internal("catalog version exhausted"))?;
    // Age the oldest observation, not the time it happened to finish publishing.
    let observed_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::internal("invalid system time"))?
        .as_secs();
    let targets = client
        .catalog()
        .await
        .map_err(|_| Error::access_denied("complete Okta catalog unavailable"))?;
    let catalog = Catalog {
        version,
        observed_at,
        targets,
    };
    let (mut policy, policy_fence) = super::policy::snapshot(ctx).await?;
    let mut fences=vec![fence,policy_fence];
    let projection = if policy.version != 0 {
        super::policy::refresh_projection(&mut policy, &catalog)?;
        super::effective::refresh_mirrors(ctx,&mut policy,&prior,&catalog,&mut fences).await?;
        Some(super::Companion::Projection(&policy))
    } else {
        None
    };
    ctx.publish(
        ctx.key("catalog", "current"),
        &catalog,
        checks,
        fences,
        "okta.governance.refresh",
        projection,
    )
    .await?;
    Ok(version)
}
