//! One secret-free command surface for the web console and the mTLS CLI. Browser
//! callback material is deliberately not part of this command type.
use crate::sso::candidate::Controller;
use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use pw_sso::resource::SsoConnectorResource;
use serde::{Deserialize, Serialize};
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Save {
        expected_revision: u64,
        resource: Box<SsoConnectorResource>,
    },
    Publish {
        expected_revision: u64,
        candidate_revision: u64,
        #[serde(default)]
        make_default: bool,
        expected_pointer_revision: Option<String>,
    },
    Rollback {
        expected_revision: u64,
        candidate_revision: u64,
        #[serde(default)]
        make_default: bool,
        expected_pointer_revision: Option<String>,
    },
    Disable {
        expected_revision: u64,
    },
}

impl Command {
    pub fn action(&self) -> &'static str {
        match self {
            Self::Status => "sso.status",
            Self::Save { .. } => "sso.save",
            Self::Publish { .. } => "sso.publish",
            Self::Rollback { .. } => "sso.rollback",
            Self::Disable { .. } => "sso.disable",
        }
    }

    pub async fn execute(
        self,
        controller: Controller<'_>,
        checks: AdmissionChecks,
        op: &str,
    ) -> Result<serde_json::Value> {
        let rollback = matches!(&self, Self::Rollback { .. });
        let result = match self {
            Self::Status => controller.status(checks).await?,
            Self::Save {
                expected_revision,
                resource,
            } => {
                controller
                    .save(checks, expected_revision, *resource, op)
                    .await?
            }
            Self::Publish {
                expected_revision,
                candidate_revision,
                make_default,
                expected_pointer_revision,
            }
            | Self::Rollback {
                expected_revision,
                candidate_revision,
                make_default,
                expected_pointer_revision,
            } => {
                controller
                    .activate(
                        checks,
                        expected_revision,
                        candidate_revision,
                        rollback,
                        make_default,
                        expected_pointer_revision.as_deref(),
                        op,
                    )
                    .await?
            }
            Self::Disable { expected_revision } => {
                controller.disable(checks, expected_revision, op).await?
            }
        };
        serde_json::to_value(result)
            .map_err(|_| Error::internal("could not encode connector status"))
    }
}
