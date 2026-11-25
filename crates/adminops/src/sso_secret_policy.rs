//! A cluster administrator is not implicitly authorized to send arbitrary process
//! environment variables to a new endpoint. The deployment owner enrolls the
//! application and its credential-bearing protocol configuration on every replica.
use pw_errs::{Error, Result};
use pw_sso::resource::{OidcSpec, SsoConnectorResource, SsoConnectorSpec};
use serde::Deserialize;
use std::sync::LazyLock;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    cluster: String,
    name: String,
    registration: SsoConnectorSpec,
}

fn oidc(a: &OidcSpec, b: &OidcSpec) -> bool {
    !a.test_mode
        && a.issuer == b.issuer
        && a.client_id == b.client_id
        && a.token_endpoint_auth_method == b.token_endpoint_auth_method
        && a.client_secret == b.client_secret
        && a.redirect_uri == b.redirect_uri
        && a.endpoints == b.endpoints
        && a.directory == b.directory
        && a.callback_uris == b.callback_uris
        && a.cli_return_uris == b.cli_return_uris
        && a.request_object == b.request_object
        && a.userinfo == b.userinfo
        && a.mfa == b.mfa
        && a.scopes == b.scopes
}
impl Grant {
    fn allows(&self, cluster: &str, r: &SsoConnectorResource) -> bool {
        if self.cluster != cluster || self.name != r.name {
            return false;
        }
        match (&r.spec, &self.registration) {
            (SsoConnectorSpec::Oidc(a), SsoConnectorSpec::Oidc(b)) => oidc(a, b),
            (SsoConnectorSpec::OktaOidc(a), SsoConnectorSpec::OktaOidc(b)) => {
                oidc(&a.oidc, &b.oidc) && a.client_authentication == b.client_authentication
            }
            (SsoConnectorSpec::Github(a), SsoConnectorSpec::Github(b)) => {
                !a.test_mode
                    && a.server == b.server
                    && a.client_id == b.client_id
                    && a.client_secret == b.client_secret
                    && a.redirect_uri == b.redirect_uri
            }
            (SsoConnectorSpec::Saml(a), SsoConnectorSpec::Saml(b)) => {
                !a.test_mode
                    && a.metadata_url == b.metadata_url
                    && a.issuer == b.issuer
                    && a.audience == b.audience
                    && a.assertion_consumer_url == b.assertion_consumer_url
                    && a.request_binding == b.request_binding
                    && a.binding == b.binding
                    && a.allow_metadata_other_canonicalization
                        == b.allow_metadata_other_canonicalization
                    && a.directory == b.directory
                    && a.signing_certificates == b.signing_certificates
                    && a.signing_key == b.signing_key
                    && a.signing_certificate == b.signing_certificate
                    && a.signing_key_next == b.signing_key_next
                    && a.signing_certificate_next == b.signing_certificate_next
                    && a.signing_key_slot == b.signing_key_slot
                    && a.decryption_key == b.decryption_key
                    && a.sign_requests == b.sign_requests
                    && a.require_signed_assertions == b.require_signed_assertions
            }
            _ => false,
        }
    }
}

pub(crate) fn authorize(cluster: &str, resource: &SsoConnectorResource) -> Result<()> {
    match &resource.spec {
        SsoConnectorSpec::Oidc(s) => s.client_secret.validate_env()?,
        SsoConnectorSpec::OktaOidc(s) => s.oidc.client_secret.validate_env()?,
        SsoConnectorSpec::Github(s) => s.client_secret.validate_env()?,
        SsoConnectorSpec::Saml(s) => {
            for r in s
                .signing_certificates
                .iter()
                .chain(&s.signing_key)
                .chain(&s.signing_certificate)
                .chain(&s.signing_key_next)
                .chain(&s.signing_certificate_next)
                .chain(&s.decryption_key)
            {
                r.validate_env()?;
            }
        }
    }
    static GRANTS: LazyLock<Vec<Grant>> = LazyLock::new(|| {
        std::env::var("PATHWARD_CANDIDATE_SECRET_POLICY")
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    });
    if !GRANTS.iter().any(|grant| grant.allows(cluster, resource)) {
        return Err(Error::access_denied("candidate registration and credential references have not been delegated by this deployment"));
    }
    Ok(())
}
