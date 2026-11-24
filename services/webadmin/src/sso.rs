//! Optional OIDC SSO federation for the console (specs/admin-console-completion; Requirement 14).
//!
//! A configured connector drives the authorization-code flow over [`pw_sso`]: redirect to the IdP
//! with a single-use `state`/`nonce`, then on callback verify the returned `state`, exchange the
//! code, verify the ID token (including the `nonce`), map claims → roles, and issue a session. The
//! connector secret never leaves the process; view-facing reads use typed secret-free summaries.

use pw_errs::{Error, Result};
use pw_sso::oidc::{self, OidcEndpoints};
use pw_sso::ClaimMapping;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Resolved runtime adapter for OIDC-family connector resources.
struct OidcConnector {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
    pub endpoints: OidcEndpoints,
    pub username_claim: String,
    pub claim_mappings: Vec<ClaimMapping>,
    approved_claims: BTreeSet<String>,
    client: oidc::ProviderClient,
    /// A measured (candidate or managed) verifier must not refresh onto untested keys.
    measured_keys: tokio::sync::OnceCell<jsonwebtoken::jwk::JwkSet>,
    allowed_algorithms: Vec<jsonwebtoken::Algorithm>,
    client_authentication: oidc::ClientAuthentication,
    required_acr: Vec<String>,
    logout_redirect: Option<reqwest::Url>,
    /// Okta workforce identity is accepted only from the fixed signed `uid` claim.
    is_okta: bool,
}

impl OidcConnector {
    /// The IdP authorization-redirect URL for the login step.
    pub fn login_redirect(&self, state: &str, nonce: &str, pkce_verifier: &str) -> String {
        let base = oidc::authorization_url(
            &self.endpoints.authorization_endpoint,
            &self.client_id,
            &self.redirect_uri,
            &self.scopes,
            state,
            nonce,
            pkce_verifier,
        );
        if self.required_acr.is_empty() {
            return base;
        }
        match reqwest::Url::parse(&base) {
            Ok(mut url) => {
                url.query_pairs_mut()
                    .append_pair("acr_values", &self.required_acr.join(" "));
                url.to_string()
            }
            Err(_) => base,
        }
    }

    /// Exchange `code`, verify the ID token (and its `nonce`), and resolve `(username, roles)`.
    pub async fn handle_callback(
        &self,
        code: &str,
        expected_nonce: &str,
        pkce_verifier: Option<&str>,
    ) -> Result<(String, Vec<String>, pw_sso::registry::AuthContext)> {
        let (username, roles, context, _) = self
            .handle_callback_with_claims(code, expected_nonce, pkce_verifier)
            .await?;
        Ok((username, roles, context))
    }

    async fn handle_callback_with_claims(
        &self,
        code: &str,
        expected_nonce: &str,
        pkce_verifier: Option<&str>,
    ) -> Result<(String, Vec<String>, pw_sso::registry::AuthContext, serde_json::Value)> {
        let id_token = self
            .client
            .exchange_code(oidc::TokenExchangeRequest {
                endpoint: &self.endpoints.token_endpoint,
                authentication: self.client_authentication,
                client_id: &self.client_id,
                client_secret: &self.client_secret,
                code,
                redirect_uri: &self.redirect_uri,
                pkce_verifier,
            })
            .await
            .inspect_err(|_| tracing::debug!("OIDC callback rejected: token exchange"))?;
        let refreshed;
        let jwks = if let Some(keys) = self.measured_keys.get() {
            keys
        } else {
            refreshed = self.client.jwks_for_token(&self.endpoints.jwks_uri, &id_token)
                .await.inspect_err(|_| tracing::debug!("OIDC callback rejected: signing keys"))?;
            &refreshed
        };
        let claims = oidc::verify_id_token(
            &id_token,
            jwks,
            &self.issuer,
            std::slice::from_ref(&self.client_id),
            &self.allowed_algorithms,
        )
        .inspect_err(|_| tracing::debug!("OIDC callback rejected: signature or claims"))?;
        // Bind the ID token to this login attempt: the nonce must match the one we stored.
        let nonce_ok = claims
            .get("nonce")
            .and_then(|n| n.as_str())
            .map(|n| n == expected_nonce)
            .unwrap_or(false);
        if !nonce_ok {
            tracing::debug!("OIDC callback rejected: nonce");
            return Err(Error::access_denied("oidc: nonce mismatch"));
        }
        let username = claims
            .get(&self.username_claim)
            .and_then(|x| x.as_str())
            .map(String::from)
            .ok_or_else(|| {
                tracing::debug!("OIDC callback rejected: username claim");
                Error::access_denied("oidc: id token missing username claim")
            })?;
        let acr_claim = claims.get("acr");
        let acr = acr_claim
            .and_then(|value| value.as_str())
            .map(str::to_string);
        if !required_acr_satisfied(&self.required_acr, acr_claim) {
            return Err(Error::access_denied(
                "oidc: required authentication context was not satisfied",
            ));
        }
        let traits = oidc::claims_to_traits(&claims, &self.approved_claims);
        let roles = pw_sso::map_roles(&self.claim_mappings, &traits);
        let workforce_upstream_id = if self.is_okta {
            claims
                .get("uid")
                .and_then(|value| value.as_str())
                .filter(|value| !value.is_empty() && !value.contains('\0'))
                .map(str::to_owned)
        } else {
            None
        };
        let subject = claims
            .get("sub")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Error::access_denied("oidc: id token missing subject"))?;
        let subject_binding = oidc_subject_binding(&self.issuer, subject);
        let auth_context = pw_sso::registry::AuthContext {
            // An ACR is an issuer-specific class; its mere presence is not MFA.
            methods: if verified_mfa(&claims) {
                vec!["oidc".into(), "mfa".into()]
            } else {
                vec!["oidc".into()]
            },
            provider_context: acr,
            oidc_subject_binding: Some(subject_binding),
            workforce_upstream_id,
        };
        Ok((username, roles, auth_context, claims))
    }
}
fn oidc_subject_binding(issuer: &str, subject: &str) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(b"pathwarden/oidc-subject-binding/v1\0");
    context.update(&(issuer.len() as u64).to_be_bytes());
    context.update(issuer.as_bytes());
    context.update(&(subject.len() as u64).to_be_bytes());
    context.update(subject.as_bytes());
    hex::encode(context.finish().as_ref())
}

fn valid_required_acr(required_acr: &[String]) -> bool {
    !required_acr.is_empty()
        && required_acr
            .iter()
            .all(|value| !value.is_empty() && value.chars().all(|ch| !ch.is_whitespace()))
}
fn valid_step_up_auth_time(started_at_unix: u64, now_unix: u64, auth_time: Option<u64>) -> bool {
    let Some(auth_time) = auth_time else {
        return false;
    };
    started_at_unix <= now_unix
        && now_unix.saturating_sub(started_at_unix) <= 300
        && auth_time >= started_at_unix
        && auth_time <= now_unix
}


fn required_acr_satisfied(
    required_acr: &[String],
    acr_claim: Option<&serde_json::Value>,
) -> bool {
    required_acr.is_empty()
        || acr_claim
            .and_then(|value| value.as_str())
            .is_some_and(|value| required_acr.iter().any(|required| required == value))
}

fn verified_mfa(verified_id_token: &serde_json::Value) -> bool {
    verified_id_token
        .get("amr")
        .and_then(|value| value.as_array())
        .is_some_and(|methods| {
            methods.iter().all(|method| method.is_string())
                && methods.iter().any(|method| method.as_str() == Some("mfa"))
        })
}

#[cfg(test)]
mod assurance_tests {
    #[test]
    fn issuer_class_or_password_alone_is_not_mfa() {
        for claims in [
            serde_json::json!({"acr":"0"}),
            serde_json::json!({"acr":"high","amr":["pwd"]}),
            serde_json::json!({"amr":"mfa"}),
            serde_json::json!({"amr":["mfa",7]}),
            serde_json::json!({"amr":[null,"mfa"]}),
        ] {
            assert!(!super::verified_mfa(&claims));
        }
        assert!(super::verified_mfa(
            &serde_json::json!({"amr":["pwd","mfa"]})
        ));
    }

    #[test]
    fn explicit_required_acr_is_exact_and_string_typed() {
        let required = vec!["urn:example:mfa".to_string()];
        assert!(super::required_acr_satisfied(
            &required,
            Some(&serde_json::json!("urn:example:mfa"))
        ));
        for claim in [
            serde_json::json!("urn:example:other"),
            serde_json::json!(["urn:example:mfa"]),
            serde_json::json!(null),
        ] {
            assert!(!super::required_acr_satisfied(&required, Some(&claim)));
        }
        assert!(super::required_acr_satisfied(&[], None));
    }
    #[test]
    fn subject_binding_is_domain_separated_and_stable() {
        let first = super::oidc_subject_binding("https://issuer.example", "alice");
        assert_eq!(first, super::oidc_subject_binding("https://issuer.example", "alice"));
        assert_ne!(first, super::oidc_subject_binding("https://other.example", "alice"));
        assert_ne!(first, super::oidc_subject_binding("https://issuer.example", "bob"));
    }

    #[test]
    fn step_up_acr_rejects_whitespace_ambiguity() {
        assert!(super::valid_required_acr(&["urn:example:mfa".into()]));
        assert!(!super::valid_required_acr(&[]));
        assert!(!super::valid_required_acr(&["urn:example mfa".into()]));
    }

    #[test]
    fn step_up_auth_time_requires_signed_integer_in_window() {
        let start = 1_000;
        let now = 1_100;
        assert!(super::valid_step_up_auth_time(start, now, Some(1_050)));
        assert!(!super::valid_step_up_auth_time(start, now, None));
        assert!(!super::valid_step_up_auth_time(start, now, Some(999)));
        assert!(!super::valid_step_up_auth_time(start, now, Some(1_101)));
        assert!(!super::valid_step_up_auth_time(start, 1_301, Some(1_200)));
        assert!(!super::valid_step_up_auth_time(1_101, now, Some(1_101)));
    }

}
/// Stream an unambiguous encoding into the digest; do not retain a second
/// serialized copy of a remote key set or a SAML certificate list.
fn trust_digest(value: &impl serde::Serialize) -> Result<ring::digest::Digest> {
    struct Writer(ring::digest::Context);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut writer = Writer(ring::digest::Context::new(&ring::digest::SHA256));
    serde_json::to_writer(&mut writer, value).map_err(|_| Error::internal("encode provider trust"))?;
    Ok(writer.0.finish())
}

#[async_trait::async_trait]
impl pw_sso::registry::SsoProvider for OidcConnector {
    async fn candidate_trust_digest(&self) -> Result<ring::digest::Digest> {
        let endpoints = &self.endpoints;
        let keys = self.measured_keys.get_or_try_init(|| self.client.fetch_jwks(&endpoints.jwks_uri)).await?;
        trust_digest(&(
            "oidc",
            &endpoints.authorization_endpoint,
            &endpoints.token_endpoint,
            &endpoints.jwks_uri,
            &endpoints.end_session_endpoint,
            keys,
        ))
    }
    async fn step_up_policy_digest(&self) -> Result<[u8; 32]> {
        let authentication = match self.client_authentication {
            oidc::ClientAuthentication::ClientSecretBasic => "client_secret_basic",
            oidc::ClientAuthentication::ClientSecretPost => "client_secret_post",
        };
        let digest = trust_digest(&(
            "oidc-step-up-policy-v1",
            &self.issuer,
            &self.client_id,
            &self.redirect_uri,
            &self.endpoints.authorization_endpoint,
            &self.endpoints.token_endpoint,
            &self.endpoints.jwks_uri,
            &self.required_acr,
            authentication,
            &self.allowed_algorithms,
            &self.scopes,
            &self.approved_claims,
            &self.claim_mappings,
            &self.username_claim,
        ))?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(digest.as_ref());
        Ok(bytes)
    }


    async fn begin(
        &self,
        request: pw_sso::registry::BeginLogin,
    ) -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        let redirect = self
            .login_redirect(&request.state, &request.nonce, &request.pkce_verifier)
            .parse()
            .map_err(|_| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: "invalid OIDC authorization endpoint".to_string(),
            })?;
        Ok(pw_sso::registry::LoginStart {
            redirect,
            state_cookie: None,
            saml_request: None,
        })
    }

    async fn complete(
        &self,
        callback: pw_sso::registry::CallbackInput,
    ) -> std::result::Result<pw_sso::registry::Authentication, pw_sso::registry::ProviderError>
    {
        if callback.error.is_some() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::UpstreamDenied,
                message: "identity provider denied login".to_string(),
            });
        }
        let code = callback
            .code
            .as_deref()
            .ok_or_else(|| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "OIDC callback omitted authorization code".to_string(),
            })?;
        let nonce =
            callback
                .expected_nonce
                .as_deref()
                .ok_or_else(|| pw_sso::registry::ProviderError {
                    category: pw_sso::registry::ProviderErrorCategory::State,
                    message: "OIDC login nonce is unavailable".to_string(),
                })?;
        let (username, roles, auth_context) = self
            .handle_callback(code, nonce, callback.pkce_verifier.as_deref())
            .await
            .map_err(|_| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Token,
                message: "OIDC authentication failed".to_string(),
            })?;
        let mut traits = pw_identity::Traits::new();
        traits.insert("username".to_string(), vec![username.clone()]);
        Ok(pw_sso::registry::Authentication {
            username,
            roles,
            traits,
            auth_context,
            connector: self.name.clone(),
        })
    }

    async fn begin_step_up(
        &self,
        request: pw_sso::registry::BeginLogin,
    ) -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        if !valid_required_acr(&self.required_acr) {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: "step-up requires nonempty whitespace-free ACR".to_string(),
            });
        }
        let mut redirect = self
            .login_redirect(&request.state, &request.nonce, &request.pkce_verifier)
            .parse::<reqwest::Url>()
            .map_err(|_| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: "invalid OIDC authorization endpoint".to_string(),
            })?;
        redirect
            .query_pairs_mut()
            .append_pair("prompt", "login")
            .append_pair("max_age", "0");
        Ok(pw_sso::registry::LoginStart {
            redirect,
            state_cookie: None,
            saml_request: None,
        })
    }

    async fn complete_step_up(
        &self,
        callback: pw_sso::registry::CallbackInput,
        started_at_unix: u64,
    ) -> std::result::Result<pw_sso::registry::FreshAuthentication, pw_sso::registry::ProviderError> {
        if !valid_required_acr(&self.required_acr) || callback.error.is_some() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "OIDC step-up was not completed".to_string(),
            });
        }
        let code = callback.code.as_deref().ok_or_else(|| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Protocol,
            message: "OIDC step-up callback omitted authorization code".to_string(),
        })?;
        let nonce = callback.expected_nonce.as_deref().ok_or_else(|| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::State,
            message: "OIDC step-up nonce is unavailable".to_string(),
        })?;
        let (username, roles, auth_context, claims) = self
            .handle_callback_with_claims(code, nonce, callback.pkce_verifier.as_deref())
            .await
            .map_err(|_| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Token,
                message: "OIDC step-up authentication failed".to_string(),
            })?;
        if roles.is_empty() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "OIDC step-up identity mapped to no roles".to_string(),
            });
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "invalid system clock".to_string(),
            })?
            .as_secs();
        let auth_time = claims.get("auth_time").and_then(|value| value.as_u64());
        if !valid_step_up_auth_time(started_at_unix, now, auth_time) {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "OIDC step-up authentication is stale or outside transaction".to_string(),
            });
        }
        let subject_binding = auth_context.oidc_subject_binding.ok_or_else(|| {
            pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "OIDC step-up token omitted subject binding".to_string(),
            }
        })?;
        Ok(pw_sso::registry::FreshAuthentication {
            username,
            subject_binding,
        })
    }

    async fn diagnose(&self) -> pw_sso::registry::DiagnosticReport {
        pw_sso::registry::DiagnosticReport {
            connector: self.name.clone(),
            passed: true,
            category: None,
        }
    }

    fn logout_redirect(&self) -> Option<reqwest::Url> {
        self.logout_redirect.clone()
    }
}

struct SamlConnector {
    name: String,
    sp: opensaml::Saml<opensaml::Sp>,
    idp: opensaml::IdpDescriptor,
    required_authn_context: Vec<String>,
    username_attribute: Option<String>,
    mappings: Vec<pw_sso::resource::ClaimMapping>,
    require_signed_assertions: bool,
}

fn saml_login_name<'a>(
    attribute: Option<&str>,
    name_id: &'a opensaml::NameId,
    attributes: &'a opensaml::Attributes,
) -> Option<&'a str> {
    let value = match attribute {
        None if name_id.format() == Some(&opensaml::NameIdFormat::EmailAddress) => name_id.value(),
        None => return None,
        Some(name) => {
            let mut matches = attributes.as_slice().iter().filter(|a| a.name() == name);
            let [value] = matches.next()?.values() else { return None };
            if matches.next().is_some() {
                return None;
            }
            value.as_str()
        }
    };
    (!value.trim().is_empty()).then_some(value)
}
fn requested_saml_authn_context(
    required: &[String],
) -> std::result::Result<Option<opensaml::RequestedAuthnContext>, opensaml::SamlError> {
    if required.is_empty() {
        return Ok(None);
    }
    let refs = required
        .iter()
        .map(|uri| opensaml::AuthnContextReference::class(uri.clone()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    opensaml::RequestedAuthnContext::new(opensaml::AuthnContextComparison::Exact, refs).map(Some)
}

fn verify_saml_authn_context(
    required: &[String],
    session: &opensaml::SsoSession,
    now: std::time::SystemTime,
    request_started_at_unix: Option<u64>,
) -> std::result::Result<(), pw_sso::registry::ProviderError> {
    if required.is_empty() {
        return Ok(());
    }
    let Some(request_started_at_unix) = request_started_at_unix else {
        return Err(saml_authn_context_error());
    };
    let satisfied = session.authn_sessions().iter().any(|authn| {
        let Some(context) = authn.authn_context() else {
            return false;
        };
        let Some(reference) = context.class_reference() else {
            return false;
        };
        let Some(instant) = authn.authn_instant() else {
            return false;
        };
        required.iter().any(|uri| uri == reference.uri())
            && saml_authn_instant_fresh(instant.as_str(), now, request_started_at_unix)
    });
    satisfied.then_some(()).ok_or_else(saml_authn_context_error)
}

fn saml_authn_instant_fresh(
    value: &str,
    now: std::time::SystemTime,
    request_started_at_unix: u64,
) -> bool {
    let Ok(instant) = time::OffsetDateTime::parse(
        value,
        &time::format_description::well_known::Rfc3339,
    ) else {
        return false;
    };
    let Ok(instant) = u128::try_from(instant.unix_timestamp_nanos()) else {
        return false;
    };
    let Ok(now) = now.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let request = std::time::Duration::from_secs(request_started_at_unix);
    instant >= request.as_nanos()
        && now.as_nanos().checked_sub(instant).is_some_and(|age| {
            age <= std::time::Duration::from_secs(300).as_nanos()
        })
}

fn saml_authn_context_error() -> pw_sso::registry::ProviderError {
    pw_sso::registry::ProviderError {
        category: pw_sso::registry::ProviderErrorCategory::Protocol,
        message: "SAML authentication context proof was unavailable".into(),
    }
}

#[cfg(test)]
mod saml_tests {
    use super::{requested_saml_authn_context, saml_authn_instant_fresh};
    use std::time::{Duration, SystemTime};

    #[test]
    fn requested_context_is_exact_and_preserves_preference_order() {
        let required = vec!["urn:test:strong".into(), "urn:test:backup".into()];
        let result = requested_saml_authn_context(&required);
        assert!(result.as_ref().is_ok_and(Option::is_some));
        let Some(context) = result.ok().flatten() else {
            return;
        };
        assert_eq!(
            context.comparison(),
            opensaml::AuthnContextComparison::Exact
        );
        assert_eq!(
            context
                .references()
                .iter()
                .map(opensaml::AuthnContextReference::uri)
                .collect::<Vec<_>>(),
            ["urn:test:strong", "urn:test:backup"]
        );
    }

    #[test]
    fn authn_instant_must_be_recent_and_not_in_future() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(saml_authn_instant_fresh(
            "2023-11-14T22:13:00Z",
            now,
            1_699_999_900
        ));
        assert!(!saml_authn_instant_fresh(
            "2023-11-14T22:00:00Z",
            now,
            1_699_999_000
        ));
        assert!(!saml_authn_instant_fresh(
            "2023-11-14T22:14:00Z",
            now,
            1_699_999_900
        ));
    }
    #[test]
    fn authn_instant_cannot_precede_request_start() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let request_start = 1_699_999_990;
        assert!(!saml_authn_instant_fresh(
            "2023-11-14T22:13:00Z",
            now,
            request_start
        ));
    }
}
#[async_trait::async_trait]
impl pw_sso::registry::SsoProvider for SamlConnector {
    async fn candidate_trust_digest(&self) -> Result<ring::digest::Digest> {
        use opensaml::constants::{Binding, CertUse};
        let metadata = self.idp.metadata();
        // Bind verifier inputs, not a metadata document's transient XML ID,
        // timestamp, or signature over otherwise identical inputs.
        trust_digest(&(
            "saml",
            metadata.get_entity_id(),
            metadata.get_single_sign_on_service(Binding::Redirect),
            metadata.is_want_authn_requests_signed(),
            metadata.x509_certificates(CertUse::Signing),
        ))
    }

    async fn begin(
        &self,
        request: pw_sso::registry::BeginLogin,
    ) -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        let relay_state = opensaml::RelayStateParam::try_from_option(Some(request.state.clone()))
            .map_err(saml_protocol_error)?;
        let requested_context =
            requested_saml_authn_context(&self.required_authn_context).map_err(saml_protocol_error)?;
        let mut options = opensaml::StartSso::redirect().relay_state(relay_state);
        if !self.required_authn_context.is_empty() {
            options = options.force_authn(opensaml::ForceAuthn::Required);
        }
        if let Some(context) = requested_context {
            options = options.requested_authn_context(context);
        }
        let started = self
            .sp
            .start_sso(&self.idp, options)
            .map_err(saml_protocol_error)?;
        let redirect = reqwest::Url::parse(
            started
                .outbound
                .redirect_url()
                .map_err(saml_protocol_error)?,
        )
        .map_err(|_| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Protocol,
            message: "SAML identity provider returned an invalid redirect URL".into(),
        })?;
        let snapshot = started.pending.snapshot();
        Ok(pw_sso::registry::LoginStart {
            redirect,
            state_cookie: None,
            saml_request: Some(pw_sso::registry::SamlRequest {
                in_response_to: snapshot.id,
                peer_entity_id: snapshot.peer_entity_id,
                expected_binding: snapshot.expected_binding,
                request_binding: snapshot.request_binding,
                acs_url: snapshot.acs_url,
                acs_binding: snapshot.acs_binding,
                acs_index: snapshot.acs_index,
                acs_is_default: snapshot.acs_is_default,
                created_at_unix: None,
            }),
        })
    }

    async fn complete(
        &self,
        input: pw_sso::registry::CallbackInput,
    ) -> std::result::Result<pw_sso::registry::Authentication, pw_sso::registry::ProviderError>
    {
        let saml = input
            .saml_request
            .ok_or_else(|| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::State,
                message: "SAML request state was not active".into(),
            })?;
        let relay_state = opensaml::RelayStateParam::try_from_option(Some(input.state.clone()))
            .map_err(saml_protocol_error)?;
        let mut snapshot = opensaml::PendingSnapshot::<opensaml::AuthnRequest>::authn_request(
            saml.in_response_to,
            relay_state,
            saml.peer_entity_id,
            saml.expected_binding,
            saml.acs_url,
            saml.acs_binding,
        );
        snapshot.request_binding = saml.request_binding;
        snapshot.acs_index = saml.acs_index;
        snapshot.acs_is_default = saml.acs_is_default;
        let pending =
            opensaml::PendingAuthnRequest::from_snapshot(snapshot).map_err(saml_protocol_error)?;
        let response = input.code.ok_or_else(|| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Protocol,
            message: "SAML callback omitted SAMLResponse".into(),
        })?;
        let fields = vec![
            opensaml::FormField::new("SAMLResponse", response),
            opensaml::FormField::new("RelayState", input.state),
        ];
        let now = std::time::SystemTime::now();
        let validation = opensaml::SamlValidationContext::new(
            now,
            opensaml::ReplayPolicy::DisabledForCompatibility,
        );
        let session = self
            .sp
            .finish_sso(
                &self.idp,
                &pending,
                opensaml::BrowserInput::<opensaml::SsoResponse>::post(fields),
                validation,
            )
            .map_err(saml_protocol_error)?;
        verify_saml_authn_context(
            &self.required_authn_context,
            &session,
            now,
            saml.created_at_unix,
        )?;
        let attributes = session.attributes();
        let username = saml_login_name(self.username_attribute.as_deref(), session.name_id(), attributes)
        .ok_or_else(|| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Mapping,
            message: "SAML assertion did not identify a single user".into(),
        })?
        .to_owned();
        let mut traits = pw_identity::Traits::new();
        let mut roles = BTreeSet::new();
        for mapping in &self.mappings {
            let Some(attribute) = attributes.get(&mapping.claim) else {
                continue;
            };
            let values: Vec<String> = attribute
                .values()
                .iter()
                .map(|value| value.as_str().to_string())
                .collect();
            let matched = mapping.value == "*" && !values.is_empty()
                || values.iter().any(|value| value == &mapping.value);
            if matched {
                roles.extend(mapping.roles.iter().cloned());
            }
            traits.insert(mapping.claim.clone(), values);
        }
        let roles: Vec<String> = roles.into_iter().collect();
        if roles.is_empty() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "SAML attributes did not map to a local role".into(),
            });
        }
        let workforce_upstream_id = if self.require_signed_assertions {
            attributes
                .get("uid")
                .and_then(|attribute| {
                    let values = attribute.values();
                    (values.len() == 1)
                        .then(|| values[0].as_str())
                        .filter(|value| !value.is_empty() && !value.contains('\0'))
                        .map(str::to_owned)
                })
        } else {
            None
        };
        Ok(pw_sso::registry::Authentication {
            username,
            roles,
            traits,
            auth_context: pw_sso::registry::AuthContext {
                methods: vec!["saml".into()],
                provider_context: None,
                oidc_subject_binding: None,
                workforce_upstream_id,
            },
            connector: self.name.clone(),
        })
    }

    async fn diagnose(&self) -> pw_sso::registry::DiagnosticReport {
        pw_sso::registry::DiagnosticReport {
            connector: self.name.clone(),
            passed: true,
            category: None,
        }
    }
}

fn saml_protocol_error(error: opensaml::SamlError) -> pw_sso::registry::ProviderError {
    tracing::debug!(%error, "SAML provider operation failed");
    pw_sso::registry::ProviderError {
        category: pw_sso::registry::ProviderErrorCategory::Protocol,
        message: "SAML protocol validation failed".into(),
    }
}

fn saml_configuration_error(error: opensaml::SamlError) -> Error {
    tracing::debug!(%error, "SAML connector configuration failed");
    Error::bad_parameter("invalid SAML connector configuration")
}

#[derive(Clone)]
struct GithubConnector {
    name: String,
    client: oidc::ProviderClient,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    organization_roles: std::collections::BTreeMap<String, Vec<String>>,
    team_roles: std::collections::BTreeMap<String, Vec<String>>,
    required_acr: Vec<String>,
}

#[derive(serde::Deserialize)]
struct GithubUser {
    login: String,
}

#[derive(serde::Deserialize)]
struct GithubOrganization {
    login: String,
}

#[derive(serde::Deserialize)]
struct GithubTeamOrganization {
    login: String,
}

#[derive(serde::Deserialize)]
struct GithubTeam {
    slug: String,
    organization: GithubTeamOrganization,
}

#[async_trait::async_trait]
impl pw_sso::registry::SsoProvider for GithubConnector {
    async fn begin(
        &self,
        request: pw_sso::registry::BeginLogin,
    ) -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        if !self.required_acr.is_empty() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "GitHub did not provide a verifiable authentication context".into(),
            });
        }
        let mut url =
            reqwest::Url::parse("https://github.com/login/oauth/authorize").map_err(|_| {
                pw_sso::registry::ProviderError {
                    category: pw_sso::registry::ProviderErrorCategory::Configuration,
                    message: "invalid GitHub authorization endpoint".into(),
                }
            })?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", "read:user read:org")
            .append_pair("state", &request.state);
        Ok(pw_sso::registry::LoginStart {
            redirect: url,
            state_cookie: None,
            saml_request: None,
        })
    }

    async fn complete(
        &self,
        input: pw_sso::registry::CallbackInput,
    ) -> std::result::Result<pw_sso::registry::Authentication, pw_sso::registry::ProviderError>
    {
        if input.error.is_some() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::UpstreamDenied,
                message: "GitHub authorization was denied".into(),
            });
        }
        let code = input.code.ok_or_else(|| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Protocol,
            message: "GitHub callback omitted authorization code".into(),
        })?;
        let token = self
            .client
            .github_exchange(
                &self.client_id,
                &self.client_secret,
                &code,
                &self.redirect_uri,
            )
            .await
            .map_err(|error| {
                provider_error(error, pw_sso::registry::ProviderErrorCategory::Token)
            })?;
        let user: GithubUser = self
            .client
            .github_get("https://api.github.com/user", &token)
            .await
            .map_err(|error| {
                provider_error(error, pw_sso::registry::ProviderErrorCategory::Protocol)
            })?;
        let organizations: Vec<GithubOrganization> = self
            .client
            .github_get("https://api.github.com/user/orgs?per_page=100", &token)
            .await
            .map_err(|error| {
                provider_error(error, pw_sso::registry::ProviderErrorCategory::Mapping)
            })?;
        let teams: Vec<GithubTeam> = self
            .client
            .github_get("https://api.github.com/user/teams?per_page=100", &token)
            .await
            .map_err(|error| {
                provider_error(error, pw_sso::registry::ProviderErrorCategory::Mapping)
            })?;
        let mut roles = BTreeSet::new();
        for organization in organizations {
            if let Some(mapped) = self.organization_roles.get(&organization.login) {
                roles.extend(mapped.iter().cloned());
            }
        }
        for team in teams {
            let key = format!("{}/{}", team.organization.login, team.slug);
            if let Some(mapped) = self.team_roles.get(&key) {
                roles.extend(mapped.iter().cloned());
            }
        }
        if roles.is_empty() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "GitHub membership did not map to a local role".into(),
            });
        }
        Ok(pw_sso::registry::Authentication {
            username: user.login,
            roles: roles.into_iter().collect(),
            traits: Default::default(),
            auth_context: pw_sso::registry::AuthContext {
                methods: vec!["github".into()],
                provider_context: None,
                oidc_subject_binding: None,
                workforce_upstream_id: None,
            },
            connector: self.name.clone(),
        })
    }

    async fn diagnose(&self) -> pw_sso::registry::DiagnosticReport {
        pw_sso::registry::DiagnosticReport {
            connector: self.name.clone(),
            passed: true,
            category: None,
        }
    }
}

fn provider_error(
    error: Error,
    category: pw_sso::registry::ProviderErrorCategory,
) -> pw_sso::registry::ProviderError {
    tracing::debug!(%error, "SSO provider operation failed");
    pw_sso::registry::ProviderError {
        category,
        message: "upstream provider operation failed".into(),
    }
}

#[derive(Default)]
pub struct OidcProviderFactory;

#[async_trait::async_trait]
impl pw_sso::registry::ProviderFactory for OidcProviderFactory {
    async fn build(
        &self,
        resource: &pw_sso::resource::SsoConnectorResource,
        mut secrets: pw_sso::registry::ResolvedConnectorSecrets,
    ) -> Result<Arc<dyn pw_sso::registry::SsoProvider>> {
        if let pw_sso::resource::SsoConnectorSpec::Saml(spec) = &resource.spec {
            let client = oidc::ProviderClient::new(spec.test_mode)?;
            let metadata = client
                .fetch_text(&spec.metadata_url, "SAML metadata endpoint")
                .await?;
            let certificates: Vec<_> = secrets
                .take_saml_metadata_pins()
                .map(opensaml::CertificatePem::new)
                .collect();
            if certificates.is_empty() {
                return Err(Error::bad_parameter(
                    "SAML connector requires a pinned signing certificate",
                ));
            }
            let idp = opensaml::IdpDescriptor::from_metadata_xml_for(
                opensaml::EntityId::try_new(&spec.issuer).map_err(saml_configuration_error)?,
                &metadata,
                opensaml::MetadataTrustPolicy::RequireSignature {
                    trusted_certificates: &certificates,
                },
            )
            .map_err(saml_configuration_error)?;
            let mut credentials = opensaml::Credentials::default();
            if let (Some(key), Some(certificate)) = (
                secrets.get("signing_key"),
                secrets.get("signing_certificate_sp"),
            ) {
                credentials.signing_key = Some(opensaml::PrivateKeyPem::new(key.expose()));
                credentials.signing_certificate =
                    Some(opensaml::CertificatePem::new(certificate.expose()));
            }
            if let Some(key) = secrets.get("decryption_key") {
                credentials.decryption_key = Some(opensaml::PrivateKeyPem::new(key.expose()));
            }
            let encryption_requested = credentials.decryption_key.is_some();
            let mut validation = opensaml::SpValidationPolicy::compatibility();
            validation.audience = opensaml::AudienceValidationPolicy::Validate;
            if spec.require_signed_assertions || encryption_requested {
                validation.assertions = opensaml::AssertionSignaturePolicy::RequireSigned;
            }
            let xml_policy = if encryption_requested {
                // The typed opensaml flow requires the key, rejects plaintext
                // responses, decrypts with bounded XML parsing, then verifies
                // the decrypted assertion's signature.
                validation.responses = opensaml::ResponseSignaturePolicy::RequireForEncryptedCbc;
                validation.xml_signatures = opensaml::XmlSignatureProfile::ExcludeWeakAlgorithms;
                opensaml::XmlPolicy {
                    encryption: opensaml::XmlEncryptionPolicy::encrypt_assertions(),
                    ..Default::default()
                }
            } else {
                opensaml::XmlPolicy::default()
            };
            if spec.sign_requests {
                validation.authn_requests = opensaml::AuthnRequestSigningPolicy::Sign;
            }
            let sp_config = opensaml::SpConfig::builder(
                opensaml::EntityId::try_new(&spec.audience).map_err(saml_configuration_error)?,
            )
            .acs_endpoint(
                opensaml::AcsEndpoint::post(&spec.assertion_consumer_url)
                    .map_err(saml_configuration_error)?,
            )
            .credentials(credentials)
            .validation(validation)
            .xml(xml_policy);
            let sp_config = if spec.use_email_name_id {
                sp_config.name_id_format(opensaml::NameIdFormat::EmailAddress)
            } else {
                sp_config
            }
            .build()
            .map_err(saml_configuration_error)?;
            let sp = opensaml::Saml::sp(sp_config).map_err(saml_configuration_error)?;
            return Ok(Arc::new(SamlConnector {
                required_authn_context: spec.required_authn_context.clone(),
                name: resource.name.clone(),
                sp,
                idp,
                username_attribute: spec.username_attribute.clone(),
                mappings: spec.mappings.clone(),
                require_signed_assertions: spec.require_signed_assertions,
            }));
        }
        if let pw_sso::resource::SsoConnectorSpec::Github(spec) = &resource.spec {
            let client_secret = secrets
                .get("client_secret")
                .ok_or_else(|| Error::bad_parameter("GitHub client secret was not resolved"))?;
            return Ok(Arc::new(GithubConnector {
                name: resource.name.clone(),
                client: oidc::ProviderClient::new(spec.test_mode)?,
                client_id: spec.client_id.clone(),
                client_secret: client_secret.expose().to_string(),
                required_acr: spec.required_acr.clone(),
                redirect_uri: spec.redirect_uri.clone(),
                organization_roles: spec.organization_roles.clone(),
                team_roles: spec.team_roles.clone(),
            }));
        }
        let (spec, client_authentication) = match &resource.spec {
            pw_sso::resource::SsoConnectorSpec::Oidc(spec) => {
                (spec, oidc::ClientAuthentication::ClientSecretPost)
            }
            pw_sso::resource::SsoConnectorSpec::OktaOidc(spec) => (
                &spec.oidc,
                match spec.client_authentication {
                    pw_sso::resource::OidcClientAuthentication::ClientSecretBasic => {
                        oidc::ClientAuthentication::ClientSecretBasic
                    }
                    pw_sso::resource::OidcClientAuthentication::ClientSecretPost => {
                        oidc::ClientAuthentication::ClientSecretPost
                    }
                },
            ),
            _ => {
                return Err(Error::bad_parameter(
                    "connector protocol provider is not installed",
                ));
            }
        };
        let client = oidc::ProviderClient::new(spec.test_mode)?;
        let endpoints = match &spec.endpoints {
            Some(endpoints) => OidcEndpoints {
                authorization_endpoint: endpoints.authorization.clone(),
                token_endpoint: endpoints.token.clone(),
                jwks_uri: endpoints.jwks.clone(),
                end_session_endpoint: None,
            },
            None => {
                let discovery = client.discover(&spec.issuer).await?;
                let method = match client_authentication {
                    oidc::ClientAuthentication::ClientSecretBasic => "client_secret_basic",
                    oidc::ClientAuthentication::ClientSecretPost => "client_secret_post",
                };
                if !discovery.token_endpoint_auth_methods.is_empty()
                    && !discovery
                        .token_endpoint_auth_methods
                        .iter()
                        .any(|supported| supported == method)
                {
                    return Err(Error::bad_parameter(
                        "configured OIDC client authentication is unsupported",
                    ));
                }
                discovery.endpoints
            }
        };
        if matches!(
            &resource.spec,
            pw_sso::resource::SsoConnectorSpec::OktaOidc(_)
        ) {
            validate_okta_endpoints(&spec.issuer, &endpoints)?;
        }
        let logout_redirect = match resource.logout_policy {
            pw_sso::resource::LogoutPolicy::LocalOnly => None,
            pw_sso::resource::LogoutPolicy::OidcRpInitiated => {
                let endpoint = endpoints.end_session_endpoint.as_deref().ok_or_else(|| {
                    Error::bad_parameter(
                        "OIDC RP-initiated logout requires a discovered end-session endpoint",
                    )
                })?;
                Some(
                    reqwest::Url::parse(endpoint)
                        .map_err(|_| Error::bad_parameter("invalid OIDC end-session endpoint"))?,
                )
            }
            pw_sso::resource::LogoutPolicy::SamlSingleLogout => {
                return Err(Error::bad_parameter(
                    "SAML logout policy cannot be used by an OIDC provider",
                ));
            }
        };
        let client_secret = secrets
            .get("client_secret")
            .ok_or_else(|| Error::bad_parameter("OIDC client secret was not resolved"))?;
        let allowed_algorithms = if spec.allowed_signing_algorithms.is_empty() {
            vec![
                jsonwebtoken::Algorithm::RS256,
                jsonwebtoken::Algorithm::ES256,
            ]
        } else {
            spec.allowed_signing_algorithms
                .iter()
                .map(|algorithm| match algorithm.as_str() {
                    "RS256" => Ok(jsonwebtoken::Algorithm::RS256),
                    "RS384" => Ok(jsonwebtoken::Algorithm::RS384),
                    "RS512" => Ok(jsonwebtoken::Algorithm::RS512),
                    "ES256" => Ok(jsonwebtoken::Algorithm::ES256),
                    "ES384" => Ok(jsonwebtoken::Algorithm::ES384),
                    _ => Err(Error::bad_parameter("unsupported OIDC signing algorithm")),
                })
                .collect::<Result<Vec<_>>>()?
        };
        Ok(Arc::new(OidcConnector {
            name: resource.name.clone(),
            issuer: spec.issuer.clone(),
            client_id: spec.client_id.clone(),
            client_secret: client_secret.expose().to_string(),
            client_authentication,
            redirect_uri: spec.redirect_uri.clone(),
            scopes: spec.scopes.join(" "),
            endpoints,
            username_claim: spec.username_claim.clone(),
            approved_claims: spec
                .mappings
                .iter()
                .map(|mapping| mapping.claim.clone())
                .collect(),
            claim_mappings: spec
                .mappings
                .iter()
                .map(|mapping| ClaimMapping {
                    claim: mapping.claim.clone(),
                    value: mapping.value.clone(),
                    roles: mapping.roles.clone(),
                })
                .collect(),
            client,
            measured_keys: tokio::sync::OnceCell::new(),
            allowed_algorithms,
            required_acr: spec.required_acr.clone(),
            logout_redirect,
            is_okta: matches!(&resource.spec, pw_sso::resource::SsoConnectorSpec::OktaOidc(_)),
        }))
    }
}

fn validate_okta_endpoints(issuer: &str, endpoints: &OidcEndpoints) -> Result<()> {
    let issuer =
        reqwest::Url::parse(issuer).map_err(|_| Error::bad_parameter("invalid Okta issuer"))?;
    for value in [
        Some(endpoints.authorization_endpoint.as_str()),
        Some(endpoints.token_endpoint.as_str()),
        Some(endpoints.jwks_uri.as_str()),
        endpoints.end_session_endpoint.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let endpoint = reqwest::Url::parse(value)
            .map_err(|_| Error::bad_parameter("invalid Okta endpoint"))?;
        if endpoint.origin() != issuer.origin()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(Error::bad_parameter(
                "Okta endpoint must use the enrolled issuer origin",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod okta_authority_tests {
    use super::*;

    #[test]
    fn saml_username_sources_do_not_fall_back_or_pick_an_ambiguous_value() {
        use opensaml::{Attribute, Attributes, AttributeValue, NameId, NameIdFormat};
        let make_attr = |values: &[&str]| Attribute::new(
            "login", None, values.iter().map(|v| AttributeValue::new(*v)).collect()
        );
        let id = NameId::new("nameid@example.test", Some(NameIdFormat::EmailAddress));
        let attrs = Attributes::new(vec![make_attr(&["login@example.test"])]);
        assert_eq!(saml_login_name(Some("login"), &id, &attrs), Some("login@example.test"));
        assert_eq!(saml_login_name(Some("missing"), &id, &attrs), None);
        assert_eq!(saml_login_name(None, &id, &attrs), Some("nameid@example.test"));
        let opaque = NameId::new("nameid@example.test", Some(NameIdFormat::Persistent));
        assert_eq!(saml_login_name(None, &opaque, &attrs), None);
        for attrs in [
            Attributes::new(vec![make_attr(&["one", "two"])]),
            Attributes::new(vec![make_attr(&["one"]), make_attr(&["two"])]),
        ] {
            assert_eq!(saml_login_name(Some("login"), &id, &attrs), None);
        }
    }

    #[test]
    fn sso_okta_endpoints_cannot_select_another_org() {
        let issuer = "https://org.test/oauth2/default";
        let origin_endpoint = format!("{issuer}/v1/authorize");
        let mut endpoints = OidcEndpoints {
            authorization_endpoint: origin_endpoint,
            token_endpoint: format!("{issuer}/v1/token"),
            jwks_uri: format!("{issuer}/v1/keys"),
            end_session_endpoint: None,
        };
        assert!(validate_okta_endpoints(issuer, &endpoints).is_ok());
        endpoints.token_endpoint = "https://other.test/v1/token".into();
        assert!(validate_okta_endpoints(issuer, &endpoints).is_err());
    }
}

#[cfg(test)]
mod sso_encryption_tests;
