//! Narrow admission checks for workforce login binding.
//!
//! This helper deliberately does not resolve aliases or provider subjects. The caller must
//! load the exact accepted integration and subject record, then carry their CAS conditions
//! into session issuance.
use super::{Integration, IntegrationMode, IntegrationSource};
use pw_errs::{Error, Result};
use pw_sso::registry::AuthContext;

/// Decode the durable integration coordinates embedded in a managed owner pointer.
pub fn owner_coordinates(owner: &str) -> Result<(String, String, String)> {
    let invalid = || Error::access_denied("invalid managed connector owner");
    let mut parts = owner
        .strip_prefix(super::PREFIX)
        .ok_or_else(invalid)?
        .split('/');
    let (Some(cluster), Some(tenant), Some(integration), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    let decode = |value: &str| {
        let bytes = hex::decode(value)
            .map_err(|_| Error::access_denied("invalid managed connector owner"))?;
        String::from_utf8(bytes)
            .map_err(|_| Error::access_denied("invalid managed connector owner"))
    };
    Ok((decode(cluster)?, decode(tenant)?, decode(integration)?))
}
/// Return the immutable upstream identifier carried by a verified protocol result.
///
/// Workforce binding is opt-in: static integrations and login-only integrations retain their
/// existing username-based behavior. Managed integrations must carry the fixed protocol mapping
/// (`uid`) before a caller can perform the durable SubjectStore lookup.
pub fn verified_upstream_id<'a>(
    auth: &'a AuthContext,
    integration: &Integration,
) -> Result<&'a str> {
    if integration.source != IntegrationSource::Managed
        || !integration.enabled
        || integration.lifecycle != super::Lifecycle::Active
        || !matches!(
            integration.mode,
            IntegrationMode::ReadOnly | IntegrationMode::Managed
        )
    {
        return Err(Error::access_denied(
            "workforce login binding is not enabled",
        ));
    }
    auth.workforce_upstream_id
        .as_deref()
        .filter(|id| !id.is_empty() && !id.contains('\0'))
        .ok_or_else(|| Error::access_denied("verified immutable workforce identity is required"))
}
