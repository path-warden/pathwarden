//! Production qualification is additional authority, never inferred from backend capabilities.

use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use pw_pathways::qualification::{CapabilityProfile, QualifiedProfile};
use pw_pathways::{Capabilities, PathwaySpec, VmBackend};
use serde::Serialize;
use std::sync::Arc;
use std::time::SystemTime;

/// Selected explicitly by the embedding server. Isolated qualification is not production admission.
#[derive(Clone)]
pub enum AdmissionPolicy {
    Development,
    Production(Arc<QualifiedProfile>),
    Qualification(Arc<CapabilityProfile>),
}

/// Describes the admission requirements, not a claim that a live host is currently ready.
#[derive(Debug, Clone, Serialize)]
pub struct AdmissionDiagnostics {
    pub mode: &'static str,
    pub profile_id: Option<String>,
    pub profile_revision: Option<String>,
    pub backend: Option<String>,
    pub required_host_id: Option<String>,
    pub required_host_generation: Option<String>,
    pub requires_qualified_runtime: bool,
}

impl AdmissionPolicy {
    pub(crate) async fn authorize(
        &self,
        spec: &PathwaySpec,
        caps: &Capabilities,
        backend: &dyn VmBackend,
        tunnel_readiness: bool,
    ) -> Result<Option<AdmissionChecks>> {
        match self {
            Self::Development => Ok(None),
            Self::Qualification(profile) => {
                profile.validate_spec(spec, caps, tunnel_readiness)?;
                Ok(None)
            }
            Self::Production(qualified) => {
                qualified
                    .profile()
                    .validate_spec(spec, caps, tunnel_readiness)?;
                let runtime = backend.qualification(spec).await?.ok_or_else(|| {
                    Error::unavailable("backend has no authenticated qualified runtime")
                })?;
                qualified.authorize(runtime, SystemTime::now()).map(Some)
            }
        }
    }

    /// Recheck at the pre-effect watermark: upstream policy reads may have consumed time.
    pub(crate) fn check_time(&self) -> Result<()> {
        if let Self::Production(profile) = self {
            if SystemTime::now() >= profile.expires_at() {
                return Err(Error::unavailable("Pathways qualification has expired"));
            }
        }
        Ok(())
    }

    pub fn diagnostics(&self) -> AdmissionDiagnostics {
        let (mode, profile, qualified) = match self {
            Self::Development => ("development", None, None),
            Self::Qualification(profile) => {
                ("isolated_qualification", Some(profile.as_ref()), None)
            }
            Self::Production(qualified) => (
                "production",
                Some(qualified.profile()),
                Some(qualified.as_ref()),
            ),
        };
        AdmissionDiagnostics {
            mode,
            profile_id: profile.map(|profile| profile.id().to_owned()),
            profile_revision: profile.map(|profile| profile.revision().to_owned()),
            backend: profile.map(|profile| profile.backend().to_owned()),
            required_host_id: qualified.map(|qualified| qualified.host_id().to_owned()),
            required_host_generation: qualified
                .map(|qualified| qualified.host_generation().to_owned()),
            requires_qualified_runtime: qualified.is_some(),
        }
    }
}
