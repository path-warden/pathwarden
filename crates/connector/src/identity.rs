//! Concrete connector authentication protocol adapter.

use crate::applications::{
    application_source_binding, load_impersonated, prepare_attempt, save_impersonated,
    validate_issued_material, ApplicationCredentials, ApplicationIssue, ApplicationTarget,
};
use crate::supervisor::RenewalFailure;
use crate::Credentials;
use pw_authclient::{Client, Response};
use pw_errs::{Error, Result};
use pw_join::{JoinCtx, JoinMethod, JoinTarget};
use pw_lifecycle::FailureClass;

/// Auth API endpoint used by the credential supervisor.
#[derive(Clone, Debug)]
pub struct IdentityClient {
    proxy_addr: String,
    ca_pem: String,
}

impl IdentityClient {
    pub fn new(proxy_addr: impl Into<String>, ca_pem: impl Into<String>) -> Self {
        Self {
            proxy_addr: proxy_addr.into(),
            ca_pem: ca_pem.into(),
        }
    }

    pub(crate) fn proxy_addr(&self) -> &str {
        &self.proxy_addr
    }

    pub async fn join(&self, token: &str, bot_name: &str) -> Result<Credentials> {
        let client = Client::new(&self.proxy_addr, None, self.ca_pem.as_bytes())?;
        let ctx = JoinCtx {
            token: token.to_string(),
            method: JoinMethod::Token,
            target: JoinTarget::Bot(bot_name.to_string()),
        };
        ctx.validate()?;
        let joined = client
            .join_relay(&ctx)
            .await
            .map_err(|class| Error::internal(format!("join failed: {class:?}")))?;
        Ok(Credentials {
            cert_pem: joined.cert_pem,
            key_pem: joined.key_pem,
            trust: joined.trust,
            token_hash: hex::encode(
                ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref(),
            ),
        })
    }

    pub async fn renew(
        &self,
        current: std::sync::Arc<Credentials>,
    ) -> std::result::Result<Credentials, RenewalFailure> {
        let cluster = pw_identity::parse_cert_der(
            &pw_ca::pem_to_der(&current.cert_pem)
                .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?,
        )
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?
        .cluster;
        let view = current
            .trust_view(&cluster, std::time::SystemTime::now())
            .map_err(|_| {
                RenewalFailure::new(FailureClass::PermanentIdentity(
                    pw_lifecycle::IdentityFailure::Expired,
                ))
            })?;
        let client = Client::with_trust_identity(
            &self.proxy_addr,
            &current.cert_pem,
            &current.key_pem,
            view,
        )
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
        let issued = client
            .renew_tls_identity()
            .await
            .map_err(RenewalFailure::new)?;
        Ok(Credentials {
            cert_pem: issued.cert_pem,
            key_pem: issued.key_pem,
            trust: issued.trust,
            token_hash: current.token_hash.clone(),
        })
    }

    pub async fn issue_application(
        &self,
        target: ApplicationTarget,
        bot: std::sync::Arc<Credentials>,
    ) -> std::result::Result<ApplicationIssue, RenewalFailure> {
        let source_binding = application_source_binding(&target, &bot)?;
        let mut lease = prepare_attempt(&target, &source_binding)?;
        let cluster = pw_identity::parse_cert_der(
            &pw_ca::pem_to_der(&bot.cert_pem)
                .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?,
        )
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?
        .cluster;
        let view = bot
            .trust_view(&cluster, std::time::SystemTime::now())
            .map_err(|_| {
                crate::supervisor::identity_failure(pw_lifecycle::IdentityFailure::Expired)
            })?;
        let credentials = match load_impersonated(&lease, &target)? {
            Some((cert_pem, key_pem)) => {
                let credentials = ApplicationCredentials { cert_pem, key_pem };
                validate_impersonated_material(&credentials, &target, &bot)?;
                credentials
            }
            None => {
                let client = Client::with_trust_identity(
                    &self.proxy_addr,
                    &bot.cert_pem,
                    &bot.key_pem,
                    view.clone(),
                )
                .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
                let body = serde_json::to_vec(&serde_json::json!({"roles": target.roles}))
                    .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
                let response = client
                    .do_with_headers(
                        http::Method::POST,
                        "/auth/v1/issue/tls/impersonate",
                        &body,
                        &[
                            ("content-type", "application/json"),
                            ("idempotency-key", lease.impersonate_operation_id.as_str()),
                        ],
                    )
                    .await
                    .map_err(|error| RenewalFailure::new(FailureClass::from_error(error)))?;
                let issued: IssuedCredentials = serde_json::from_slice(&classified_body(response)?)
                    .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
                let credentials = ApplicationCredentials {
                    cert_pem: issued.cert_pem,
                    key_pem: issued.key_pem,
                };
                validate_impersonated_material(&credentials, &target, &bot)?;
                save_impersonated(
                    &mut lease,
                    &target,
                    &credentials.cert_pem,
                    &credentials.key_pem,
                )?;
                credentials
            }
        };
        let client = Client::with_trust_identity(
            &self.proxy_addr,
            &credentials.cert_pem,
            &credentials.key_pem,
            view,
        )
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
        let body = serde_json::to_vec(&serde_json::json!({
            "app_name": target.name, "session_id": lease.session_id
        }))
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
        let response = client
            .do_with_headers(
                http::Method::POST,
                "/auth/v1/issue/tls/app",
                &body,
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", lease.app_operation_id.as_str()),
                ],
            )
            .await
            .map_err(|error| RenewalFailure::new(FailureClass::from_error(error)))?;
        let issued: IssuedCredentials = serde_json::from_slice(&classified_body(response)?)
            .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
        Ok(ApplicationIssue {
            credentials: ApplicationCredentials {
                cert_pem: issued.cert_pem,
                key_pem: issued.key_pem,
            },
            lease,
        })
    }
}

fn validate_impersonated_material(
    credentials: &ApplicationCredentials,
    target: &ApplicationTarget,
    bot: &Credentials,
) -> std::result::Result<(), RenewalFailure> {
    let identity = validate_issued_material(credentials, bot, std::time::SystemTime::now())
        .map_err(|_| {
            crate::supervisor::identity_failure(pw_lifecycle::IdentityFailure::InvalidIdentity)
        })?;
    if std::collections::BTreeSet::from_iter(identity.identity.roles.iter())
        != std::collections::BTreeSet::from_iter(target.roles.iter())
        || identity.route_to_app.is_some()
        || identity.route_to_database.is_some()
        || identity.route_to_cluster.is_some()
        || identity.bot_name.is_some()
        || identity.renewable
    {
        return Err(crate::supervisor::identity_failure(
            pw_lifecycle::IdentityFailure::InvalidIdentity,
        ));
    }
    Ok(())
}

fn classified_body(response: Response) -> std::result::Result<Vec<u8>, RenewalFailure> {
    if let Some(class) = response.failure_class() {
        return Err(RenewalFailure::new(class));
    }
    response
        .into_result()
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))
}

#[derive(serde::Deserialize)]
struct IssuedCredentials {
    cert_pem: String,
    key_pem: String,
}
