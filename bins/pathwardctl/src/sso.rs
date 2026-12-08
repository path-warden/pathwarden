use clap::{Args, Subcommand};
use http::Method;
use pw_adminops::sso_command::Command;
use pw_authclient::Client;
use pw_errs::{Error, Result};
use serde_json::json;
use std::{fs::File, io::BufReader, path::PathBuf};
use uuid::Uuid;

#[derive(Args)]
pub(super) struct Target {
    name: String,
    #[arg(long)]
    expected_revision: u64,
}
#[derive(Args)]
pub(super) struct Activation {
    #[command(flatten)]
    target: Target,
    #[arg(long)]
    candidate_revision: u64,
    /// Set the cluster default in the same transaction as activation.
    #[arg(long)]
    make_default: bool,
    /// Required to replace an existing default. Obtain it from status.
    #[arg(long, requires = "make_default")]
    expected_pointer_revision: Option<String>,
}
#[derive(Subcommand)]
pub(super) enum Action {
    /// Print this CLI's versioned JSON Schema without connecting to a cluster.
    Schema,
    Status {
        name: String,
    },
    /// Compare local intent to the current draft, without returning server configuration.
    Plan {
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Stage an inactive native connector or a versioned SAML YAML resource.
    Draft {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        file: PathBuf,
    },
    /// Print the public SP metadata XML for this exact, inactive SAML candidate.
    Metadata {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        candidate_revision: u64,
    },
    /// Print a one-use browser handoff; sign in as the same operator to complete the real callback.
    Test {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        candidate_revision: u64,
        #[arg(long)]
        web_url: String,
    },
    Publish {
        #[command(flatten)]
        activation: Activation,
        /// Operator whose completed browser test must match this candidate.
        #[arg(long)]
        tested_by: Option<String>,
    },
    Rollback(Activation),
    Disable(Target),
    /// Delete a managed draft/publication; preserves default and last ready routes.
    Delete(Target),
}

fn read_resource(path: PathBuf) -> Result<Box<pw_sso::resource::SsoConnectorResource>> {
    let reader = BufReader::new(File::open(&path).map_err(|error| {
        Error::not_found(format!("cannot open candidate file {}: {error}", path.display()))
    })?);
    // A parser message may echo a supplied scalar. Report location, not candidate contents.
    if matches!(path.extension().and_then(|ext| ext.to_str()), Some("yaml" | "yml")) {
        pw_sso::saml_document::read_candidate_yaml(reader)
            .map(Box::new)
            .map_err(|error| Error::bad_parameter(format!("{}: {error}", path.display())))
    } else {
        serde_json::from_reader(reader).map_err(|error| {
            Error::bad_parameter(format!("{}:{}:{}: invalid connector resource JSON",
                path.display(), error.line(), error.column()))
        })
    }
}

impl Action {
    pub(super) async fn execute(mut self, client: &Client) -> Result<String> {
        let tested_by = match &mut self {
            Self::Publish { tested_by, .. } => tested_by.take(),
            _ => None,
        };
        let rollback = matches!(self, Self::Rollback(_));
        let metadata = matches!(self, Self::Metadata { .. });
        let manage = |name, cmd| -> Result<_> {
            Ok((
                name,
                "manage",
                serde_json::to_value(cmd).map_err(|_| Error::internal("encode SSO command"))?,
                None,
            ))
        };
        let (name, suffix, body, origin) = match self {
            Self::Schema => return Ok(pw_sso::resource::connector_schema().to_string()),
            Self::Test {
                target,
                candidate_revision,
                web_url,
            } => {
                let url: http::Uri = web_url
                    .parse()
                    .map_err(|_| Error::bad_parameter("invalid HTTPS console origin"))?;
                if url.scheme_str() != Some("https")
                    || url.authority().is_none_or(|a| a.as_str().contains('@'))
                    || url.path() != "/"
                    || url.query().is_some()
                    || web_url.contains('#')
                {
                    return Err(Error::bad_parameter(
                        "use the HTTPS console origin without credentials, path, query or fragment",
                    ));
                }
                (
                    target.name,
                    "candidate/handoff",
                    json!({"expected_revision":target.expected_revision,"candidate_revision":candidate_revision}),
                    Some(web_url),
                )
            }
            Self::Status { name } => manage(name, Command::Status)?,
            Self::Metadata { target, candidate_revision } => manage(target.name, Command::Metadata {
                expected_revision: target.expected_revision, candidate_revision,
            })?,
            Self::Plan { name, file } => manage(name, Command::Plan { resource: read_resource(file)? })?,
            Self::Delete(target) => manage(target.name, Command::Delete { expected_revision: target.expected_revision })?,
            Self::Draft { target, file } => {
                manage(
                    target.name,
                    Command::Save {
                        expected_revision: target.expected_revision,
                        resource: read_resource(file)?,
                    },
                )?
            }
            Self::Disable(target) => manage(
                target.name,
                Command::Disable {
                    expected_revision: target.expected_revision,
                },
            )?,
            Self::Publish { activation: input, .. } | Self::Rollback(input) => {
                let Activation {
                    target,
                    candidate_revision,
                    make_default,
                    expected_pointer_revision,
                } = input;
                let expected_revision = target.expected_revision;
                manage(
                    target.name,
                    if rollback {
                        Command::Rollback {
                            expected_revision,
                            candidate_revision,
                            make_default,
                            expected_pointer_revision,
                        }
                    } else {
                        Command::Publish {
                            expected_revision,
                            candidate_revision,
                            make_default,
                            expected_pointer_revision,
                            tested_by,
                        }
                    },
                )?
            }
        };
        if name.is_empty()
            || matches!(name.as_str(), "." | "..")
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Error::bad_parameter("invalid connector name"));
        }
        let op = Uuid::new_v4().to_string();
        let result = client
            .do_with_headers(
                Method::POST,
                &format!("/auth/v1/connectors/{name}/{suffix}"),
                &serde_json::to_vec(&body).map_err(|_| Error::internal("encode SSO command"))?,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", &op),
                ],
            )
            .await?;
        if !(200..300).contains(&result.status) {
            return Err(Error::bad_parameter(format!(
                "connector {name}: HTTP {}; refresh status before retrying",
                result.status
            )));
        }
        if metadata {
            return serde_json::from_slice(&result.body)
                .map_err(|_| Error::internal("invalid SAML metadata response"));
        }
        let result: serde_json::Value = serde_json::from_slice(&result.body)
            .map_err(|_| Error::internal("invalid SSO response"))?;
        if let Some(origin) = origin {
            let ticket = result["ticket"]
                .as_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| Error::internal("invalid browser handoff"))?;
            return Ok(json!({"url":format!("{}/web/admin/connectors#handoff={ticket}",origin.trim_end_matches('/'))}).to_string());
        }
        serde_json::to_string_pretty(&result)
            .map_err(|_| Error::internal("encode connector status"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_saml_draft_requires_its_mapped_role() -> Result<()> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/config/resources/okta-saml.yaml");
        let candidate = read_resource(path)?;
        assert!(candidate.validate(&Default::default()).is_err());
        candidate.validate(&["viewer".to_owned()].into_iter().collect())
    }

    #[test]
    fn source_registration_without_destination_trust_is_not_a_candidate() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/config/teleport/resources/okta-saml.yaml");
        assert!(matches!(read_resource(path), Err(Error::BadParameter(_))));
    }
}
