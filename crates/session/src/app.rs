//! Per-request application assertions carried only by authenticated ownership metadata.

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, RouteToApp};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::SystemTime;

/// Auth's result and the immutable source binding attested by the authenticated proxy.
/// Deliberately not Debug: the token must not enter diagnostics.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppAssertion {
    pub operation_id: String,
    pub token: String,
    pub username: String,
    pub route: RouteToApp,
    pub source_ip: Option<IpAddr>,
    pub expires_at: SystemTime,
}

impl AppAssertion {
    pub fn validate(&self, context: &AuthContext, session_expiry: SystemTime) -> Result<()> {
        let certificate = context.certificate().ok_or_else(|| {
            Error::access_denied("application assertion requires a verified source")
        })?;
        if self.operation_id.is_empty()
            || self.operation_id.len() > 512
            || self.token.is_empty()
            || self.token.len() > 12 * 1024
            || self.username != context.identity().username
            || certificate.route_to_app.as_ref() != Some(&self.route)
            || self.route.name.is_empty()
            || self.route.session_id.is_empty()
            || self.expires_at <= SystemTime::now()
            || self.expires_at > session_expiry.min(context.expires_at())
        {
            return Err(Error::access_denied(
                "application assertion binding is invalid or expired",
            ));
        }
        Ok(())
    }
}

/// One authorization per request; implementations cannot return a cross-request cached token.
#[async_trait]
pub trait AppAssertionProvider: Send + Sync {
    async fn issue(&self) -> Result<AppAssertion>;
}

/// A source-issued assertion may authorize only the one request on its authenticated channel.
pub struct ForwardedAssertion(Mutex<Option<AppAssertion>>);

impl ForwardedAssertion {
    pub fn new(assertion: AppAssertion) -> Self {
        Self(Mutex::new(Some(assertion)))
    }
}

#[async_trait]
impl AppAssertionProvider for ForwardedAssertion {
    async fn issue(&self) -> Result<AppAssertion> {
        self.0
            .lock()
            .take()
            .ok_or_else(|| Error::access_denied("application assertion was already consumed"))
    }
}
