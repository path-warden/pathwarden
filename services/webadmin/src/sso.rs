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
    pub stable_subject_claim: String,
    pub verified_email_claim: Option<String>,
    pub mapping_claims: BTreeSet<String>,
    enrolled_endpoints: bool,
    pub release_claims: BTreeSet<String>,
    /// Default-on cap; disabling it requires a reviewed local credential lifetime.
    pub cap_by_evidence_expiry: bool,
    pub claim_mappings: Vec<ClaimMapping>,
    login_rules: Option<ConnectorPolicy>,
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
    ) -> Result<(
        String,
        Vec<String>,
        pw_sso::registry::AuthContext,
        pw_identity::Traits,
        Option<pw_sso::transaction::MappingExplanation>,
    )> {
        let (username, roles, context, _, traits, explanation) = self
            .handle_callback_with_claims(code, expected_nonce, pkce_verifier)
            .await?;
        Ok((username, roles, context, traits, explanation))
    }

    async fn handle_callback_with_claims(
        &self,
        code: &str,
        expected_nonce: &str,
        pkce_verifier: Option<&str>,
    ) -> Result<(
        String,
        Vec<String>,
        pw_sso::registry::AuthContext,
        serde_json::Value,
        pw_identity::Traits,
        Option<pw_sso::transaction::MappingExplanation>,
    )> {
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
        let signed_email_verified = claims
            .get("email_verified")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if [&self.username_claim, &self.stable_subject_claim].iter().any(|claim|
            claim.as_str() == "email" || self.verified_email_claim.as_deref() == Some(claim.as_str()))
            && !signed_email_verified
        {
            return Err(Error::access_denied("oidc: email username is not verified"));
        }
        let acr_claim = claims.get("acr");
        let acr = acr_claim
            .and_then(|value| value.as_str())
            .map(str::to_string);
        if !required_acr_satisfied(&self.required_acr, acr_claim) {
            return Err(Error::access_denied(
                "oidc: required authentication context was not satisfied",
            ));
        }
        let mut mapping_traits = project_claims(&claims, &self.mapping_claims)?;
        if let Some((key, value)) =
            verified_email_trait(&claims, self.verified_email_claim.as_deref())
        {
            if let Some(email_claim) = &self.verified_email_claim {
                mapping_traits.insert(email_claim.clone(), vec![value.clone()]);
            }
            mapping_traits.insert(key, vec![value]);
        } else {
            mapping_traits.remove("email");
            if let Some(email_claim) = &self.verified_email_claim {
                mapping_traits.remove(email_claim);
            }
        }
        let (roles, traits, explanation) = apply_mapping_policy(
            self.login_rules.as_ref(),
            &mapping_traits,
            &self.claim_mappings,
            &self.release_claims,
        )
        .map_err(mapping_error)?;
        let workforce_upstream_id = if self.is_okta {
            claims
                .get("uid")
                .and_then(|value| value.as_str())
                .filter(|value| !value.is_empty() && !value.contains('\0'))
                .map(str::to_owned)
        } else {
            None
        };
        let oidc_subject = claims
            .get("sub")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty() && !value.contains('\0'))
            .ok_or_else(|| Error::access_denied("oidc: token subject missing"))?;
        let subject = claims
            .get(&self.stable_subject_claim)
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty() && !value.contains('\0'))
            .ok_or_else(|| Error::access_denied("oidc: stable subject claim missing"))?;
        let subject_binding = oidc_subject_binding(&self.issuer, oidc_subject);
        let auth_context = pw_sso::registry::AuthContext {
            methods: if verified_mfa(&claims) {
                vec!["oidc".into(), "mfa".into()]
            } else {
                vec!["oidc".into()]
            },
            provider_context: acr,
            oidc_subject_binding: Some(subject_binding),
            issuer: Some(self.issuer.clone()),
            stable_subject: Some(subject.to_owned()),
            workforce_upstream_id,
            authority_until_unix: self
                .cap_by_evidence_expiry
                .then(|| claims.get("exp").and_then(|value| value.as_u64()))
                .flatten(),
        };
        Ok((username, roles, auth_context, claims, traits, explanation))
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
fn verified_email_trait(
    claims: &serde_json::Value,
    claim_name: Option<&str>,
) -> Option<(String, String)> {
    let verified = claims
        .get("email_verified")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !verified {
        return None;
    }
    let claim_name = claim_name.unwrap_or("email");
    let value = claims.get(claim_name).and_then(|value| value.as_str())?;
    (value.len() <= 256 && value.contains('@') && !value.chars().any(|c| c.is_whitespace() || c.is_control()))
        .then(|| ("email".to_string(), value.to_string()))
}
fn project_claims(
    claims: &serde_json::Value,
    allowed: &BTreeSet<String>,
) -> Result<pw_identity::Traits> {
    const MAX_VALUES: usize = 32;
    const MAX_VALUE_BYTES: usize = 256;
    let mut traits = pw_identity::Traits::new();
    let Some(map) = claims.as_object() else {
        return Ok(traits);
    };
    for (key, value) in map.iter().filter(|(key, _)| allowed.contains(*key)) {
        let values = match value {
            serde_json::Value::String(value)
                if !value.is_empty() && value.len() <= MAX_VALUE_BYTES =>
            {
                vec![value.clone()]
            }
            serde_json::Value::Array(values)
                if !values.is_empty() && values.len() <= MAX_VALUES =>
            {
                let mut strings = Vec::with_capacity(values.len());
                for value in values {
                    let Some(value) = value.as_str() else {
                        return Err(Error::access_denied("oidc: released trait is not string typed"));
                    };
                    if value.is_empty() || value.len() > MAX_VALUE_BYTES {
                        return Err(Error::access_denied("oidc: released trait exceeds bounds"));
                    }
                    strings.push(value.to_string());
                }
                strings
            }
            _ => return Err(Error::access_denied("oidc: released trait has invalid shape")),
        };
        traits.insert(key.clone(), values);
    }
    Ok(traits)
}
#[derive(Clone)]
struct ConnectorPolicy {
    rules: pw_sso::MappingPolicy,
    destinations: BTreeSet<String>,
}
impl ConnectorPolicy {
    fn compile(policy: Option<&pw_sso::MappingPolicy>) -> Option<Self> {
        policy.map(|rules| Self {
            destinations: rules.approved_roles.iter().cloned().collect(),
            rules: rules.clone(),
        })
    }
}
fn apply_mapping_policy(
    policy: Option<&ConnectorPolicy>,
    input: &pw_identity::Traits,
    legacy: &[ClaimMapping],
    release: &BTreeSet<String>,
) -> std::result::Result<
    (
        Vec<String>,
        pw_identity::Traits,
        Option<pw_sso::transaction::MappingExplanation>,
    ),
    pw_sso::transaction::MappingOutcome,
> {
    let Some(policy) = policy else {
        return Ok((
            pw_sso::map_roles(legacy, input),
            input
                .iter()
                .filter(|(key, _)| release.contains(*key))
                .map(|(key, values)| (key.clone(), values.clone()))
                .collect::<pw_identity::Traits>(),
            None,
        ));
    };
    // Concrete destinations were checked at resource admission. Never generate role authority from assertion text.
    let evaluation = pw_sso::evaluate_mapping(&policy.rules, input, &policy.destinations)?;
    let traits = evaluation
        .traits
        .into_iter()
        .filter(|(key, _)| release.contains(key))
        .collect::<pw_identity::Traits>();
    let mut explanation = evaluation.explanation;
    explanation.released_traits = traits.keys().cloned().collect();
    Ok((evaluation.roles, traits, Some(explanation)))
}

fn mapping_error(outcome: pw_sso::transaction::MappingOutcome) -> Error {
    let message = match outcome {
        pw_sso::transaction::MappingOutcome::MissingInput => "mapping missing required input",
        pw_sso::transaction::MappingOutcome::NoMatch => "mapping produced no role match",
        pw_sso::transaction::MappingOutcome::ForbiddenTarget => {
            "mapping targeted a forbidden role or trait"
        }
        pw_sso::transaction::MappingOutcome::StaleTarget => {
            "mapping targeted a stale role or trait"
        }
        pw_sso::transaction::MappingOutcome::MissingReleasedTrait => {
            "mapping required a missing released trait"
        }
        pw_sso::transaction::MappingOutcome::Rejected => "mapping policy rejected the assertion",
        pw_sso::transaction::MappingOutcome::Matched => "mapping policy returned an invalid result",
    };
    Error::access_denied(message)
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
    use std::collections::BTreeSet;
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
    fn email_projection_requires_signed_verification() {
        assert!(super::verified_email_trait(
            &serde_json::json!({"email":"a@example.com"}),
            None
        )
        .is_none());
        assert!(super::verified_email_trait(
            &serde_json::json!({"email":"a@example.com","email_verified":false}),
            None
        )
        .is_none());
        assert_eq!(
            super::verified_email_trait(
                &serde_json::json!({"mail":"a@example.com","email_verified":true}),
                Some("mail")
            ),
            Some(("email".into(), "a@example.com".into()))
        );
    }

    #[test]
    fn release_projection_excludes_mapping_only_and_unverified_email() -> pw_errs::Result<()> {
        let claims = serde_json::json!({
            "mapped": "role-value",
            "email": "a@example.com",
            "email_verified": false
        });
        let mut mapping = BTreeSet::new();
        mapping.insert("mapped".to_string());
        let mut release = BTreeSet::new();
        release.insert("email".to_string());
        let mapped = super::project_claims(&claims, &mapping)?;
        let released = super::project_claims(&claims, &release)?;
        assert!(mapped.contains_key("mapped"));
        assert!(!released.contains_key("mapped"));
        assert!(super::verified_email_trait(&claims, None).is_none());
        Ok(())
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
        if !self.enrolled_endpoints { validate_okta_endpoints(&self.issuer,endpoints)?; }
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
            (&self.mapping_claims, &self.release_claims, &self.stable_subject_claim, &self.verified_email_claim),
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
        let (username, roles, auth_context, traits, mapping_explanation) = self
            .handle_callback(code, nonce, callback.pkce_verifier.as_deref())
            .await
            .map_err(|error| {
                let message = error.to_string();
                if message.contains("mapping ") {
                    pw_sso::registry::ProviderError {
                        category: pw_sso::registry::ProviderErrorCategory::Mapping,
                        message,
                    }
                } else {
                    pw_sso::registry::ProviderError {
                        category: pw_sso::registry::ProviderErrorCategory::Token,
                        message: "OIDC authentication failed".into(),
                    }
                }
            })?;
        Ok(pw_sso::registry::Authentication {
            username,
            roles,
            traits,
            auth_context,
            connector: self.name.clone(),
            mapping_explanation,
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
        let (username, roles, auth_context, claims, _, _) = self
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
        let username = pw_webuser::federated_principal(
            &self.name, &self.issuer, auth_context.stable_subject.as_deref(), &username,
        ).map_err(|_| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Mapping,
            message: "invalid step-up subject".into(),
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
    issuer: String,
    sp: opensaml::Saml<opensaml::Sp>,
    idp: opensaml::IdpDescriptor,
    required_authn_context: Vec<String>,
    username_attribute: Option<String>,
    stable_subject_attribute: Option<String>,
    trusted_username_attribute: Option<String>,
    verified_email_attribute: Option<String>,
    allow_verified_email: bool,
    trait_allowlist: BTreeSet<String>,
    mappings: Vec<ClaimMapping>,
    login_rules: Option<ConnectorPolicy>,
    require_signed_assertions: bool,
    cap_by_evidence_expiry: bool,
    trust_expiry: pw_sso::registry::TrustExpiry,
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

fn saml_trait_values(attribute: &opensaml::Attribute) -> std::result::Result<Vec<String>, ()> {
    let values = attribute.values();
    if values.is_empty() || values.len() > 32 {
        return Err(());
    }
    let mut result = Vec::with_capacity(values.len());
    for value in values {
        let value = value.as_str();
        if value.is_empty() || value.len() > 256 {
            return Err(());
        }
        result.push(value.to_string());
    }
    Ok(result)
}

fn saml_single_attribute<'a>(
    attributes: &'a opensaml::Attributes,
    name: &str,
) -> Option<&'a opensaml::Attribute> {
    let mut matches = attributes.as_slice().iter().filter(|attribute| attribute.name() == name);
    let attribute = matches.next()?;
    matches.next().is_none().then_some(attribute)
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

fn saml_authority_until_unix(
    session: &opensaml::SsoSession,
    cap_by_evidence_expiry: bool,
) -> std::result::Result<Option<u64>, pw_sso::registry::ProviderError> {
    let sessions = session
        .authn_sessions()
        .iter()
        .filter_map(|authn| authn.not_on_or_after());
    let evidence = session.not_on_or_after().filter(|_| cap_by_evidence_expiry);
    sessions.chain(evidence).try_fold(None, |earliest: Option<u64>, instant| {
        let at = parse_saml_deadline(instant.as_str()).ok_or_else(|| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Protocol,
            message: "SAML authority deadline could not be represented".into(),
        })?;
        Ok(Some(earliest.map_or(at, |previous| previous.min(at))))
    })
}

fn parse_saml_deadline(instant: &str) -> Option<u64> {
    time::OffsetDateTime::parse(
        instant,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .and_then(|t| u64::try_from(t.unix_timestamp()).ok())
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
        let username_attribute = self
            .trusted_username_attribute
            .as_deref()
            .or(self.username_attribute.as_deref());
        let username = saml_login_name(username_attribute, session.name_id(), attributes)
            .ok_or_else(|| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "SAML assertion did not identify a single user".into(),
            })?
            .to_owned();
        let mut traits = pw_identity::Traits::new();
        let mut roles = BTreeSet::new();
        let values_for = |claim: &str| {
            let email = claim == "email" || Some(claim) == self.verified_email_attribute.as_deref();
            let source = if email {
                let Some(name) = self.verified_email_attribute.as_deref().filter(|_| self.allow_verified_email) else {
                    return Ok(None);
                };
                name
            } else {
                claim
            };
            let mut found = attributes.as_slice().iter().filter(|a| a.name() == source);
            let Some(attribute) = found.next() else { return Ok(None) };
            let invalid = || pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "SAML attribute was ambiguous, malformed or exceeded bounds".into(),
            };
            if found.next().is_some() {
                return Err(invalid());
            }
            let values = saml_trait_values(attribute).map_err(|_| invalid())?;
            if email && !(values.len() == 1 && values[0].contains('@')
                && !values[0].chars().any(|c| c.is_whitespace() || c.is_control())) {
                return Err(invalid());
            }
            Ok(Some(values))
        };
        for mapping in &self.mappings {
            let Some(values) = values_for(&mapping.claim)? else { continue };
            if mapping.value == "*" || values.contains(&mapping.value) {
                roles.extend(mapping.roles.iter().cloned());
            }
            // Before release allowlists, explicit mappings also selected the SAML traits.
            if self.trait_allowlist.is_empty() && !pw_sso::resource::is_protected_trait_key(&mapping.claim) {
                traits.insert(mapping.claim.clone(), values);
            }
        }
        for claim in &self.trait_allowlist {
            if let Some(values) = values_for(claim)? {
                traits.insert(claim.clone(), values);
            }
        }
        let (roles, traits, mapping_explanation) = if self.login_rules.is_some() {
            let mut mapping_traits = pw_identity::Traits::new();
            if let Some(policy) = &self.login_rules {
                for key in policy
                    .rules
                    .rules
                    .iter()
                    .map(|r| &r.claim)
                    .chain(policy.rules.transforms.iter().map(|t| &t.claim))
                {
                    if !mapping_traits.contains_key(key) {
                        if let Some(values) = values_for(key)? {
                            mapping_traits.insert(key.clone(), values);
                        }
                    }
                }
            }
            apply_mapping_policy(
                self.login_rules.as_ref(),
                &mapping_traits,
                &self.mappings,
                &self.trait_allowlist,
            )
            .map_err(|outcome| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: format!("SAML mapping rejected: {outcome:?}"),
            })?
        } else {
            (roles.into_iter().collect(), traits, None)
        };
        if roles.is_empty() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "SAML attributes did not map to a local role".into(),
            });
        }
        let stable_subject = self
            .stable_subject_attribute
            .as_deref()
            .and_then(|claim| saml_single_attribute(attributes, claim))
            .and_then(|attribute| {
                let values = attribute.values();
                (values.len() == 1)
                    .then(|| values[0].as_str())
                    .filter(|value| !value.is_empty() && !value.contains('\0'))
                    .map(str::to_owned)
            });
        if self.stable_subject_attribute.is_some() && stable_subject.is_none() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "SAML configured stable subject was missing or ambiguous".into(),
            });
        }
        let workforce_upstream_id = if self.require_signed_assertions {
            saml_single_attribute(attributes, "uid")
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
                issuer: Some(self.issuer.clone()),
                stable_subject,
                workforce_upstream_id,
                authority_until_unix: saml_authority_until_unix(
                    &session,
                    self.cap_by_evidence_expiry,
                )?,
            },
            connector: self.name.clone(),
            mapping_explanation,
        })
    }

    async fn diagnose(&self) -> pw_sso::registry::DiagnosticReport {
        pw_sso::registry::DiagnosticReport {
            connector: self.name.clone(),
            passed: true,
            category: None,
        }
    }
    async fn trust_expiry(&self) -> Option<pw_sso::registry::TrustExpiry> {
        Some(self.trust_expiry)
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
    server: String,
    api_origin: String,
    authorization_endpoint: String,
    token_endpoint: String,
    trait_allowlist: BTreeSet<String>,
    client: oidc::ProviderClient,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    organization_roles: std::collections::BTreeMap<String, Vec<String>>,
    team_roles: std::collections::BTreeMap<String, Vec<String>>,
    required_acr: Vec<String>,
    login_rules: Option<ConnectorPolicy>,
}

#[derive(serde::Deserialize)]
struct GithubUser {
    login: String,
    id: u64,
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

fn release_github_trait(
    values: &mut Vec<String>,
    value: String,
) -> std::result::Result<(), pw_sso::registry::ProviderError> {
    if values.len() >= 32 || value.is_empty() || value.len() > 256 {
        return Err(pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Mapping,
            message: "GitHub released trait exceeds bounds".into(),
        });
    }
    values.push(value);
    Ok(())
}

impl GithubConnector {
    async fn github_members<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: &str,
        budget: &mut usize,
        member_budget: &mut usize,
        deadline: tokio::time::Instant,
    ) -> std::result::Result<Vec<T>, pw_sso::registry::ProviderError> {
        let mut next = Some(format!("{}/{}?per_page=100", self.api_origin, path));
        let mut all = Vec::new();
        while let Some(uri) = next {
            if *budget == 0 {
                return Err(pw_sso::registry::ProviderError {
                    category: pw_sso::registry::ProviderErrorCategory::Mapping,
                    message: "GitHub membership pagination exceeded the safety limit".into(),
                });
            }
            *budget -= 1;
            let (mut page, continuation) = tokio::time::timeout_at(
                deadline,
                self.client
                    .github_get_page::<Vec<T>>(&uri, token, &self.api_origin),
            )
            .await
            .map_err(|_| {
                provider_error(
                    Error::unavailable("membership deadline exceeded"),
                    pw_sso::registry::ProviderErrorCategory::UpstreamUnavailable,
                )
            })?
            .map_err(|e| provider_error(e, pw_sso::registry::ProviderErrorCategory::Mapping))?;
            if page.len() > *member_budget {
                return Err(pw_sso::registry::ProviderError {
                    category: pw_sso::registry::ProviderErrorCategory::Mapping,
                    message: "GitHub membership result exceeded the safety limit".into(),
                });
            }
            *member_budget -= page.len();
            all.append(&mut page);
            next = continuation;
        }
        Ok(all)
    }
}

#[async_trait::async_trait]
impl pw_sso::registry::SsoProvider for GithubConnector {
    async fn candidate_trust_digest(&self) -> Result<ring::digest::Digest> {
        // GitHub verifies through the registered TLS API, not through an assertion signing key.
        // build_measured also binds the complete registration and resolved OAuth secret.
        Ok(ring::digest::digest(
            &ring::digest::SHA256,
            self.api_origin.as_bytes(),
        ))
    }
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
        let mut url = reqwest::Url::parse(&self.authorization_endpoint).map_err(|_| {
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
            .github_exchange_at(
                &self.token_endpoint,
                &self.client_id,
                &self.client_secret,
                &code,
                &self.redirect_uri,
            )
            .await
            .map_err(|error| {
                provider_error(error, pw_sso::registry::ProviderErrorCategory::Token)
            })?;
        let (user, _): (GithubUser, _) = self
            .client
            .github_get_page(
                &format!("{}/user", self.api_origin),
                &token,
                &self.api_origin,
            )
            .await
            .map_err(|error| {
                provider_error(error, pw_sso::registry::ProviderErrorCategory::Protocol)
            })?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut membership_budget = 32usize;
        let mut member_budget = 3200usize;
        let organizations: Vec<GithubOrganization> = self
            .github_members(
                "user/orgs",
                &token,
                &mut membership_budget,
                &mut member_budget,
                deadline,
            )
            .await?;
        let teams: Vec<GithubTeam> = self
            .github_members(
                "user/teams",
                &token,
                &mut membership_budget,
                &mut member_budget,
                deadline,
            )
            .await?;
        let mut roles = BTreeSet::new();
        let mut traits = pw_identity::Traits::new();
        let mut mapping_traits = pw_identity::Traits::new();
        if self.login_rules.is_some() {
            mapping_traits.insert("login".into(), vec![user.login.clone()]);
            mapping_traits.insert("github_id".into(), vec![user.id.to_string()]);
        }
        for organization in organizations {
            if let Some(mapped) = self.organization_roles.get(&organization.login) {
                roles.extend(mapped.iter().cloned());
            }
            if self.login_rules.is_some(){mapping_traits.entry("organizations".into()).or_default().push(organization.login);} else if self.trait_allowlist.contains("organizations") {
                release_github_trait(traits.entry("organizations".into()).or_default(), organization.login)?;
            }
        }
        for team in teams {
            let key = format!("{}/{}", team.organization.login, team.slug);
            if let Some(mapped) = self.team_roles.get(&key) {
                roles.extend(mapped.iter().cloned());
            }
            if self.login_rules.is_some() {
                mapping_traits.entry("teams".into()).or_default().push(key);
            } else if self.trait_allowlist.contains("teams") {
                release_github_trait(traits.entry("teams".into()).or_default(), key)?;
            }
        }
        let (roles, mut traits, mapping_explanation) = if self.login_rules.is_some() {
            apply_mapping_policy(
                self.login_rules.as_ref(),
                &mapping_traits,
                &[],
                &self.trait_allowlist,
            )
            .map_err(|outcome| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: format!("GitHub mapping rejected: {outcome:?}"),
            })?
        } else {
            (roles.into_iter().collect(), traits, None)
        };
        if roles.is_empty() {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Mapping,
                message: "GitHub membership did not map to a local role".into(),
            });
        }
        let stable_subject = user.id.to_string();
        if self.login_rules.is_none() && self.trait_allowlist.contains("login") {
            release_github_trait(traits.entry("login".into()).or_default(), user.login.clone())?;
        }
        if self.login_rules.is_none() && self.trait_allowlist.contains("github_id") {
            traits.insert("github_id".into(), vec![stable_subject.clone()]);
        }
        Ok(pw_sso::registry::Authentication {
            username: user.login,
            roles: roles.into_iter().collect(),
            traits,
            auth_context: pw_sso::registry::AuthContext {
                methods: vec!["github".into()],
                provider_context: None,
                oidc_subject_binding: None,
                issuer: Some(self.server.clone()),
                stable_subject: Some(stable_subject),
                workforce_upstream_id: None,
                authority_until_unix: None,
            },
            connector: self.name.clone(),
            mapping_explanation,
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
    let detail = error.to_string().to_ascii_lowercase();
    use pw_sso::registry::ProviderErrorCategory as Category;
    let (category, message) = if detail.contains("github membership rate limit") {
        (
            Category::RateLimited,
            "GitHub quota exhausted; retry after the quota resets",
        )
    } else if detail.contains("github membership") && detail.contains("restricted") {
        (
            Category::RestrictedVisibility,
            "Approve organization SSO access and verify read:org scope",
        )
    } else {
        (category, "upstream provider operation failed")
    };
    pw_sso::registry::ProviderError {
        category,
        message: message.into(),
    }
}
fn valid_saml_pins(
    pins: impl Iterator<Item = String>,
) -> Result<(Vec<opensaml::CertificatePem>, pw_sso::registry::TrustExpiry)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::internal("system clock before epoch"))?
        .as_secs() as i64;
    valid_saml_pins_at(pins, now)
}
fn valid_saml_pins_at(
    pins: impl Iterator<Item = String>,
    now: i64,
) -> Result<(Vec<opensaml::CertificatePem>, pw_sso::registry::TrustExpiry)> {
    let mut trusted = Vec::new();
    let mut earliest = i64::MAX;
    let mut start = 0;
    for pem in pins {
        let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|_| Error::bad_parameter("invalid SAML certificate PEM"))?;
        let cert = parsed
            .parse_x509()
            .map_err(|_| Error::bad_parameter("invalid SAML certificate"))?;
        let from = cert.validity().not_before.timestamp();
        let until = cert.validity().not_after.timestamp();
        if from <= now && now < until {
            earliest = earliest.min(until);
            start = start.max(from);
            trusted.push(opensaml::CertificatePem::new(pem));
        }
    }
    if trusted.is_empty() {
        return Err(Error::access_denied("no currently valid SAML metadata pin"));
    }
    Ok((
        trusted,
        pw_sso::registry::TrustExpiry {
            not_before_unix: u64::try_from(start).ok(),
            not_after_unix: u64::try_from(earliest).ok(),
            signing_key_expires_at_unix: None,
        },
    ))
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
            let (certificates, mut trust_expiry) =
                valid_saml_pins(secrets.take_saml_metadata_pins())?;
            let idp = opensaml::IdpDescriptor::from_metadata_xml_for(
                opensaml::EntityId::try_new(&spec.issuer).map_err(saml_configuration_error)?,
                &metadata,
                opensaml::MetadataTrustPolicy::RequireSignature {
                    trusted_certificates: &certificates,
                },
            )
            .map_err(saml_configuration_error)?;
            let signing_certificates = idp
                .metadata()
                .x509_certificates(opensaml::constants::CertUse::Signing);
            let count = signing_certificates.len();
            let (keys, validity) = valid_saml_pins(signing_certificates.into_iter().map(|cert| {
                format!("-----BEGIN CERTIFICATE-----\n{cert}\n-----END CERTIFICATE-----")
            }))?;
            // OpenSAML consumes all advertised keys. Do not pass it an expired or premature key.
            if keys.len() != count {
                return Err(Error::access_denied(
                    "SAML metadata contains a signing key outside its validity window",
                ));
            }
            trust_expiry.signing_key_expires_at_unix = validity.not_after_unix;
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
                require_signed_assertions: spec.require_signed_assertions,
                name: resource.name.clone(),
                issuer: spec.issuer.clone(),
                sp,
                idp,
                username_attribute: spec.username_attribute.clone(),
                stable_subject_attribute: spec.stable_subject_attribute.clone(),
                trusted_username_attribute: spec.trusted_username_attribute.clone(),
                verified_email_attribute: spec.verified_email_attribute.clone(),
                allow_verified_email: spec.allow_verified_email,
                trait_allowlist: spec.trait_allowlist.iter().cloned().collect(),
                mappings: spec
                    .mappings
                    .iter()
                    .map(|mapping| ClaimMapping {
                        claim: mapping.claim.clone(),
                        value: mapping.value.clone(),
                        roles: mapping.roles.clone(),
                    })
                    .collect(),
                login_rules: ConnectorPolicy::compile(resource.login_rules.as_ref()),
                cap_by_evidence_expiry: resource.cap_by_evidence_expiry,
                trust_expiry,
            }));
        }
        if let pw_sso::resource::SsoConnectorSpec::Github(spec) = &resource.spec {
            let client_secret = secrets
                .get("client_secret")
                .ok_or_else(|| Error::bad_parameter("GitHub client secret was not resolved"))?;
            let (authorization_endpoint, token_endpoint, api_origin) =
                oidc::ProviderClient::github_endpoints(&spec.server)?;
            return Ok(Arc::new(GithubConnector {
                name: resource.name.clone(),
                server: spec.server.clone(),
                api_origin,
                authorization_endpoint,
                token_endpoint,
                trait_allowlist: spec.trait_allowlist.iter().cloned().collect(),
                client: oidc::ProviderClient::github(spec.test_mode)?,
                client_id: spec.client_id.clone(),
                client_secret: client_secret.expose().to_string(),
                required_acr: spec.required_acr.clone(),
                login_rules: ConnectorPolicy::compile(resource.login_rules.as_ref()),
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
            stable_subject_claim: spec.stable_subject_claim.clone(),
            verified_email_claim: spec.verified_email_claim.clone(),
            cap_by_evidence_expiry: resource.cap_by_evidence_expiry,
            enrolled_endpoints: spec.endpoints.is_some(),
            mapping_claims: spec
                .mappings
                .iter()
                .map(|mapping| mapping.claim.clone())
                .chain(spec.verified_email_claim.iter().cloned())
                .chain(spec.trait_allowlist.iter().cloned())
                .chain(resource.login_rules.iter().flat_map(|p| {
                    p.rules
                        .iter()
                        .map(|r| r.claim.clone())
                        .chain(p.transforms.iter().map(|t| t.claim.clone()))
                }))
                .collect(),
            release_claims: spec.trait_allowlist.iter().cloned().collect(),
            claim_mappings: spec
                .mappings
                .iter()
                .map(|mapping| ClaimMapping {
                    claim: mapping.claim.clone(),
                    value: mapping.value.clone(),
                    roles: mapping.roles.clone(),
                })
                .collect(),
            login_rules: ConnectorPolicy::compile(resource.login_rules.as_ref()),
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

#[cfg(test)]
mod github_subject_tests {
    use super::*;
    use axum::{
        routing::{get, post},
        Json, Router,
    };
    use pw_sso::registry::{CallbackInput, SsoProvider};
    use serde_json::json;

    async fn verify() -> pw_test_support::TestResult<pw_sso::registry::AuthContext> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let server = listener.local_addr()?.to_string();
        let base = format!("http://{server}");
        let app = Router::new()
            .route(
                "/token",
                post(|| async { Json(json!({"access_token":"fixture"})) }),
            )
            .route(
                "/api/v3/user",
                get(|| async { Json(json!({"login":"member","id":712})) }),
            )
            .route(
                "/api/v3/user/orgs",
                get(|| async { Json(json!([{"login":"engineering"}])) }),
            )
            .route("/api/v3/user/teams", get(|| async { Json(json!([])) }));
        let service = tokio::spawn(async move { axum::serve(listener, app).await });
        let connector = GithubConnector {
            name: "test".into(),
            server,
            api_origin: format!("{base}/api/v3"),
            authorization_endpoint: format!("{base}/authorize"),
            token_endpoint: format!("{base}/token"),
            trait_allowlist: Default::default(),
            client: oidc::ProviderClient::github(true)?,
            client_id: "test".into(),
            client_secret: "fixture".into(),
            redirect_uri: "https://client.test/callback".into(),
            organization_roles: [("engineering".into(), vec!["reader".into()])].into(),
            team_roles: Default::default(),
            required_acr: vec![],
            login_rules: None,
        };
        let result = connector
            .complete(CallbackInput {
                state: "state".into(),
                code: Some("code".into()),
                error: None,
                expected_nonce: None,
                pkce_verifier: None,
                saml_request: None,
            })
            .await;
        service.abort();
        Ok(result.map_err(|e| e.message)?.auth_context)
    }

    #[tokio::test]
    async fn identical_numeric_subjects_from_distinct_ghes_instances_do_not_alias(
    ) -> pw_test_support::TestResult {
        let (left, right) = tokio::try_join!(verify(), verify())?;
        assert_eq!(left.stable_subject.as_deref(), Some("712"));
        assert_eq!(left.stable_subject, right.stable_subject);
        assert!(left.issuer.is_some() && right.issuer.is_some());
        assert_ne!(left.issuer, right.issuer);
        Ok(())
    }
}
