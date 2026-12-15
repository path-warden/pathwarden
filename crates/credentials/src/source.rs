//! Resolve accepted source provenance while retaining live authority through signing.

use crate::CredentialAuthorityDeps;
use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use pw_identity::AuthContext;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceKind {
    Tls,
    Session,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
/// Accepted source identity, independent of a particular transport's finite trust deadline.
pub(crate) struct SourceProvenance {
    pub(crate) kind: SourceKind,
    pub(crate) operation_id: String,
    pub(crate) credential_id: String,
    pub(crate) expires_at: SystemTime,
}

pub(crate) async fn source_authority(
    state: &CredentialAuthorityDeps,
    parent: &AuthContext,
) -> Result<(SourceProvenance, AdmissionChecks)> {
    if parent.certificate().is_some() {
        let fingerprint = parent.certificate_fingerprint().ok_or_else(|| {
            Error::access_denied("credential source has no verified TLS fingerprint")
        })?;
        let mut checks = state
            .locks
            .check_guarded(&parent.identity().username)
            .await?;
        let origin =
            pw_ca::credential_origin(state.backend.as_ref(), state.audit.as_ref(), fingerprint)
                .await?;
        checks.add_conditions(origin.authority_conditions());
        Ok((
            SourceProvenance {
                kind: SourceKind::Tls,
                operation_id: origin.operation_id,
                credential_id: origin.credential_id,
                expires_at: origin.expires,
            },
            checks,
        ))
    } else {
        let sessions = state.web_sessions.as_ref().ok_or_else(|| {
            Error::access_denied("session credential derivation is not configured")
        })?;
        let origin = sessions.credential_origin(parent).await?;
        Ok((
            SourceProvenance {
                kind: SourceKind::Session,
                operation_id: origin.operation_id,
                credential_id: origin.session_id,
                expires_at: origin.expires_at,
            },
            origin.checks,
        ))
    }
}
