//! One secret-free command surface for the web console and the mTLS CLI. Browser
//! callback material is deliberately not part of this command type.
use crate::sso::candidate::{ActivationInput, Controller};
use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use pw_sso::resource::SsoConnectorResource;
use serde::{Deserialize, Serialize};
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Schema,
    Status,
    Plan { resource: Box<SsoConnectorResource> },
    /// Build the same verifier used for a candidate test and return only its public SP XML.
    Metadata { expected_revision: u64, candidate_revision: u64 },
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tested_by: Option<String>,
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
    Delete { expected_revision: u64 },
}

impl Command {
    pub fn action(&self) -> &'static str {
        match self {
            Self::Schema => "sso.schema",
            Self::Status => "sso.status",
            Self::Plan { .. } => "sso.plan",
            Self::Metadata { .. } => "sso.metadata",
            Self::Save { .. } => "sso.save",
            Self::Publish { .. } => "sso.publish",
            Self::Rollback { .. } => "sso.rollback",
            Self::Disable { .. } => "sso.disable",
            Self::Delete { .. } => "sso.delete",
        }
    }

    pub async fn execute(
        mut self,
        controller: Controller<'_>,
        checks: AdmissionChecks,
        op: &str,
    ) -> Result<serde_json::Value> {
        let rollback = matches!(&self, Self::Rollback { .. });
        let tester = match &mut self {
            Self::Publish { tested_by, .. } => tested_by.take(),
            _ => None,
        };
        let result = match self {
            Self::Schema => {
                checks.check()?;
                return Ok(pw_sso::resource::connector_schema());
            }
            Self::Status => controller.status(checks).await?,
            Self::Plan { resource } => controller.plan(checks, *resource).await?,
            Self::Metadata { expected_revision, candidate_revision } => {
                let xml = controller.metadata(checks, expected_revision, candidate_revision).await?;
                return Ok(serde_json::Value::String(xml));
            }
            Self::Delete { expected_revision } => controller.delete(checks, expected_revision, op).await?,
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
                ..
            }
            | Self::Rollback {
                expected_revision,
                candidate_revision,
                make_default,
                expected_pointer_revision,
            } => {
                controller
                    .activate(ActivationInput {
                        checks,
                        expected: expected_revision,
                        candidate: candidate_revision,
                        rollback,
                        select: make_default,
                        pointer_revision: expected_pointer_revision.as_deref(),
                        tested_by: tester.as_deref(),
                        operation: op,
                    })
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
