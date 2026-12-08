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
    directory: Option<pw_sso::directory::DirectoryResolver>,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub callback_uris: BTreeSet<String>,
    pub cli_return_uris: BTreeSet<String>,
    pub post_logout_redirect_uris: BTreeSet<String>,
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
    max_age_secs: Option<u64>,
    prompt: Option<String>,
    userinfo: Option<pw_sso::resource::OidcUserInfoSpec>,
    request_signer: Option<oidc::RequestSigner>,
    mfa_client_id: Option<String>,
    mfa_client_secret: Option<String>,
    mfa_client_authentication: oidc::ClientAuthentication,
    mfa_required_acr: Vec<String>,
    logout_redirect: Option<reqwest::Url>,
    /// Okta workforce identity is accepted only from the fixed signed `uid` claim.
    is_okta: bool,
}

impl OidcConnector {
    fn authorization_request(
        &self, input: &pw_sso::registry::BeginLogin, step_up: bool,
    ) -> Result<reqwest::Url> {
        let uri = input.return_to.as_deref().unwrap_or(&self.redirect_uri);
        if !(uri == self.redirect_uri || self.callback_uris.contains(uri)) || input.pkce_verifier.is_empty() {
            return Err(Error::bad_parameter("unregistered callback or absent PKCE verifier"));
        }
        let (client, acr) = match (step_up, self.mfa_client_id.as_ref()) {
            (true, Some(id)) => (id, &self.mfa_required_acr),
            _ => (&self.client_id, &self.required_acr),
        };
        let base = oidc::authorization_url(&self.endpoints.authorization_endpoint, client, uri, &self.scopes,
            &input.state, &input.nonce, &input.pkce_verifier);
        let mut url = reqwest::Url::parse(&base).map_err(|_| Error::bad_parameter("invalid authorization URL"))?;
        if !acr.is_empty() {
            url.query_pairs_mut().append_pair("acr_values", &acr.join(" "));
        }
        let prompt = if step_up { Some("login") } else { self.prompt.as_deref() };
        if let Some(prompt) = prompt {
            url.query_pairs_mut().append_pair("prompt", prompt);
        }
        let max_age = if step_up { Some(0) } else { self.max_age_secs };
        if let Some(age) = max_age {
            url.query_pairs_mut().append_pair("max_age", &age.to_string());
        }
        if let Some(signer) = &self.request_signer {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)
                .map_err(|_| Error::internal("invalid system clock"))?.as_secs();
            let mut claims = serde_json::json!({"iss":client,"aud":self.issuer,"iat":now,"exp":now+120,"jti":input.state});
            for (key, value) in url.query_pairs() {
                claims[key.as_ref()] = serde_json::Value::String(value.into_owned());
            }
            if let Some(age) = max_age { claims["max_age"] = age.into(); }
            url.query_pairs_mut().append_pair("request", &signer.sign(&claims)?);
        }
        Ok(url)
    }


    async fn handle_callback_with_claims(
        &self,
        expected_nonce: &str,
        request: oidc::TokenExchangeRequest<'_>,
    ) -> Result<(
        String,
        Vec<String>,
        pw_sso::registry::AuthContext,
        serde_json::Value,
        pw_identity::Traits,
        Option<pw_sso::transaction::MappingExplanation>,
    )> {
        let client_id = request.client_id;
        if request.pkce_verifier.is_none_or(str::is_empty)
            || !(request.redirect_uri == self.redirect_uri || self.callback_uris.contains(request.redirect_uri))
        {
            return Err(Error::access_denied("oidc: missing PKCE or unregistered callback"));
        }
        let token_response = self
            .client
            .exchange_code_with_access_token(request)
            .await
            .inspect_err(|_| tracing::debug!("OIDC callback rejected: token exchange"))?;
        let id_token = token_response.id_token;
        let refreshed;
        let jwks = if let Some(keys) = self.measured_keys.get() {
            keys
        } else {
            refreshed = self.client.jwks_for_token(&self.endpoints.jwks_uri, &id_token)
                .await.inspect_err(|_| tracing::debug!("OIDC callback rejected: signing keys"))?;
            &refreshed
        };
        let mut claims = oidc::verify_id_token(
            &id_token,
            jwks,
            &self.issuer,
            std::slice::from_ref(&client_id.to_string()),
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
        if let Some(max_age) = self.max_age_secs {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::internal("invalid system clock"))?
                .as_secs();
            let auth_time = claims.get("auth_time").and_then(serde_json::Value::as_u64);
            if auth_time.is_none_or(|value| value > now || now.saturating_sub(value) > max_age) {
                return Err(Error::access_denied("oidc: authenticated session exceeded max_age"));
            }
        }
        let workforce_upstream_id = if self.is_okta {
            claims
                .get("uid")
                .and_then(|value| value.as_str())
                .filter(|value| !value.is_empty() && !value.contains('\0'))
                .map(str::to_owned)
        } else if let Some(tenant) = claims.get("tid").and_then(|v|v.as_str()).filter(|t| {
            t.len()==36 && t.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()})
        }) {
            // Use only tenant-bound verified ID-token claims, never the pairwise `sub`,
            // a mapped username, or a userinfo/directory-supplied object identifier.
            (self.issuer == format!("https://login.microsoftonline.com/{tenant}/v2.0"))
                .then(|| claims.get("oid").and_then(|v|v.as_str()).map(str::to_owned)).flatten()
        } else {
            None
        };
        if let Some(userinfo) = &self.userinfo {
            let access_token = token_response
                .access_token
                .as_deref()
                .ok_or_else(|| Error::access_denied("oidc: UserInfo requires an access token"))?;
            let userinfo_claims = self
                .client
                .fetch_userinfo(&userinfo.endpoint, access_token)
                .await
                .map_err(|_| Error::access_denied("oidc: UserInfo request failed"))?;
            let expected_sub = claims.get("sub").and_then(serde_json::Value::as_str);
            let actual_sub = userinfo_claims.get("sub").and_then(serde_json::Value::as_str);
            if expected_sub.is_none() || actual_sub != expected_sub {
                return Err(Error::access_denied("oidc: UserInfo subject mismatch"));
            }
            if let (Some(target), Some(source)) = (claims.as_object_mut(), userinfo_claims.as_object()) {
                for claim in &userinfo.mapped_claims {
                    if let Some(value) = source.get(claim) {
                        target.insert(claim.clone(), value.clone());
                    }
                }
            }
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
        let required_acr = if self.mfa_client_id.as_deref() == Some(client_id) { &self.mfa_required_acr } else { &self.required_acr };
        if !required_acr_satisfied(required_acr, acr_claim) {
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
        if let Some(directory) = &self.directory {
            let claim = pw_sso::directory::GROUP_CLAIM;
            let groups = directory.resolve(pw_sso::directory::VerifiedInput::Oidc(&claims)).await?;
            mapping_traits.remove(claim);
            if !groups.is_empty() {
                mapping_traits.insert(claim.to_owned(), groups);
            }
        }
        let (roles, traits, explanation) = apply_mapping_policy(
            self.login_rules.as_ref(),
            &mapping_traits,
            &self.claim_mappings,
            &self.release_claims,
        )
        .map_err(mapping_error)?;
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
            saml_logout: None,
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
    fn validate_callback_uri(&self, requested: Option<&str>) -> bool {
        let Some(uri) = requested else {
            return true;
        };
        self.callback_uris.contains(uri)
            || uri == self.redirect_uri
    }
    fn select_callback_uri(
        &self,
        requested: Option<&str>,
    ) -> std::result::Result<Option<String>, pw_sso::registry::ProviderError> {
        let selected = requested
            .map(str::to_owned)
            .or_else(|| Some(self.redirect_uri.clone()));
        if self.validate_callback_uri(selected.as_deref()) {
            Ok(selected)
        } else {
            Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: "OIDC callback is not registered".into(),
            })
        }
    }
    fn validate_cli_return_uri(&self, requested: Option<&str>) -> bool {
        requested.is_none_or(|uri| self.cli_return_uris.contains(uri))
    }
    fn select_cli_return_uri(
        &self,
        requested: Option<&str>,
    ) -> std::result::Result<Option<String>, pw_sso::registry::ProviderError> {
        let selected = requested.map(str::to_owned);
        if self.validate_cli_return_uri(selected.as_deref()) {
            Ok(selected)
        } else {
            Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: "OIDC CLI return URI is not registered".into(),
            })
        }
    }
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
            &self.mfa_client_id,
            &self.mfa_required_acr,
            match self.mfa_client_authentication {
                oidc::ClientAuthentication::ClientSecretBasic => "mfa_client_secret_basic",
                oidc::ClientAuthentication::ClientSecretPost => "mfa_client_secret_post",
            },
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
        let redirect = self.authorization_request(&request, false).map_err(|_| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Configuration,
            message: "unable to build OIDC authorization request".into(),
        })?;
        Ok(pw_sso::registry::LoginStart {
            redirect,
            state_cookie: None,
            saml_request: None,
            saml_post: None,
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
        let redirect_uri = callback.redirect_uri.as_deref().unwrap_or(&self.redirect_uri);
        let (username, roles, auth_context, _, traits, mapping_explanation) = self
            .handle_callback_with_claims(
                nonce,
                oidc::TokenExchangeRequest {
                    endpoint: &self.endpoints.token_endpoint,
                    authentication: self.client_authentication,
                    client_id: &self.client_id,
                    client_secret: &self.client_secret,
                    code,
                    redirect_uri,
                    pkce_verifier: callback.pkce_verifier.as_deref(),
                },
            )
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
        let acr = if self.mfa_client_id.is_some() || self.mfa_client_secret.is_some() {
            &self.mfa_required_acr
        } else {
            &self.required_acr
        };
        if !valid_required_acr(acr) {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Configuration,
                message: "step-up requires nonempty whitespace-free ACR".to_string(),
            });
        }
        let redirect = self.authorization_request(&request, true).map_err(|_| pw_sso::registry::ProviderError {
            category: pw_sso::registry::ProviderErrorCategory::Configuration,
            message: "unable to build OIDC step-up request".into(),
        })?;
        Ok(pw_sso::registry::LoginStart {
            redirect,
            state_cookie: None,
            saml_request: None,
            saml_post: None,
        })
    }

    async fn complete_step_up(
        &self,
        callback: pw_sso::registry::CallbackInput,
        started_at_unix: u64,
    ) -> std::result::Result<pw_sso::registry::FreshAuthentication, pw_sso::registry::ProviderError> {
        let use_mfa = self.mfa_client_id.is_some() || self.mfa_client_secret.is_some();
        let required_acr = if use_mfa { &self.mfa_required_acr } else { &self.required_acr };
        if !valid_required_acr(required_acr) || callback.error.is_some() {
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
        let client_id = self.mfa_client_id.as_deref().unwrap_or(&self.client_id);
        let client_secret = self.mfa_client_secret.as_deref().unwrap_or(&self.client_secret);
        let client_authentication = if use_mfa {
            self.mfa_client_authentication
        } else {
            self.client_authentication
        };
        let (username, roles, auth_context, claims, _, _) = self
            .handle_callback_with_claims(
                nonce,
                oidc::TokenExchangeRequest {
                    endpoint: &self.endpoints.token_endpoint,
                    authentication: client_authentication,
                    client_id,
                    client_secret,
                    code,
                    redirect_uri: callback.redirect_uri.as_deref().unwrap_or(&self.redirect_uri),
                    pkce_verifier: callback.pkce_verifier.as_deref(),
                },
            )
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

    fn logout_return_uri(&self) -> Option<String> {
        self.post_logout_redirect_uris.iter().next().cloned()
    }

    fn begin_logout(
        &self,
        request: pw_sso::registry::LogoutRequest,
    ) -> std::result::Result<Option<pw_sso::registry::LogoutStart>, pw_sso::registry::ProviderError> {
        let Some(mut redirect) = self.logout_redirect() else { return Ok(None) };
        let mut query = redirect.query_pairs_mut();
        if let Some(uri) = request.post_logout_redirect_uri.as_deref() {
            query.append_pair("post_logout_redirect_uri", uri);
        }
        query.append_pair("state", &request.state);
        query.append_pair("client_id", &self.client_id);
        drop(query);
        Ok(Some(pw_sso::registry::LogoutStart { redirect, saml: None }))
    }

    fn logout_redirect(&self) -> Option<reqwest::Url> {
        self.logout_redirect.clone()
    }
}

struct SamlConnector {
    directory: Option<pw_sso::directory::DirectoryResolver>,
    name: String,
    issuer: String,
    sp: opensaml::Saml<opensaml::Sp>,
    idp: opensaml::IdpDescriptor,
    request_binding: opensaml::SsoRequestBinding,
    single_logout: bool,
    authn_context_comparison: opensaml::AuthnContextComparison,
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
fn requested_saml_authn_context_with_comparison(
    required: &[String],
    comparison: opensaml::AuthnContextComparison,
) -> std::result::Result<Option<opensaml::RequestedAuthnContext>, opensaml::SamlError> {
    if required.is_empty() {
        return Ok(None);
    }
    let refs = required
        .iter()
        .map(|uri| opensaml::AuthnContextReference::class(uri.clone()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    opensaml::RequestedAuthnContext::new(comparison, refs).map(Some)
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
    use super::{requested_saml_authn_context_with_comparison, saml_authn_instant_fresh};
    use std::time::{Duration, SystemTime};

    #[test]
    fn requested_context_is_exact_and_preserves_preference_order() {
        let required = vec!["urn:test:strong".into(), "urn:test:backup".into()];
        let result = requested_saml_authn_context_with_comparison(&required, opensaml::AuthnContextComparison::Exact);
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

    async fn step_up_policy_digest(&self) -> Result<[u8; 32]> {
        if !self.require_signed_assertions || self.stable_subject_attribute.is_none()
            || self.required_authn_context.is_empty() {
            return Err(Error::bad_parameter("SAML approval requires signed assertions, an immutable subject attribute and an accepted authentication context"));
        }
        let trust = self.candidate_trust_digest().await?;
        let digest = trust_digest(&("saml-action-v1", &self.name, &self.issuer,
            &self.stable_subject_attribute, &self.required_authn_context, trust.as_ref()))?;
        digest.as_ref().try_into().map_err(|_| Error::internal("unexpected policy digest length"))
    }

    async fn begin_step_up(&self, request: pw_sso::registry::BeginLogin)
        -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        self.step_up_policy_digest().await.map_err(|_| saml_authn_context_error())?;
        self.begin(request).await
    }

    async fn complete_step_up(&self, mut input: pw_sso::registry::CallbackInput, started: u64)
        -> std::result::Result<pw_sso::registry::FreshAuthentication, pw_sso::registry::ProviderError> {
        self.step_up_policy_digest().await.map_err(|_| saml_authn_context_error())?;
        if input.error.is_some() {
            return Err(saml_authn_context_error());
        }
        input.saml_request.as_mut().ok_or_else(saml_authn_context_error)?.created_at_unix = Some(started);
        let fresh = self.complete(input).await?;
        let subject = fresh.auth_context.stable_subject.as_deref().ok_or_else(saml_authn_context_error)?;
        let principal = pw_webuser::federated_principal(&self.name, &self.issuer, Some(subject), &fresh.username)
            .map_err(|_| saml_authn_context_error())?;
        Ok(pw_sso::registry::FreshAuthentication { username: principal.clone(), subject_binding: principal })
    }

    async fn begin(
        &self,
        request: pw_sso::registry::BeginLogin,
    ) -> std::result::Result<pw_sso::registry::LoginStart, pw_sso::registry::ProviderError> {
        let relay_state = opensaml::RelayStateParam::try_from_option(Some(request.state.clone()))
            .map_err(saml_protocol_error)?;
        let requested_context = requested_saml_authn_context_with_comparison(
            &self.required_authn_context,
            self.authn_context_comparison,
        )
        .map_err(saml_protocol_error)?;
        let mut options = match self.request_binding {
            opensaml::SsoRequestBinding::Post => opensaml::StartSso::post(),
            _ => opensaml::StartSso::redirect(),
        }
        .relay_state(relay_state);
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
        let saml_post = if self.request_binding == opensaml::SsoRequestBinding::Post {
            let form = started.outbound.post_form().map_err(saml_protocol_error)?;
            Some(pw_sso::registry::SamlPostForm {
                action: form.action().as_str().to_string(),
                fields: form
                    .fields()
                    .iter()
                    .map(|field| (field.name().to_string(), field.value().to_string()))
                    .collect(),
            })
        } else {
            None
        };
        let redirect_target = if let Some(form) = &saml_post {
            form.action.clone()
        } else {
            started
                .outbound
                .redirect_url()
                .map_err(saml_protocol_error)?
                .to_string()
        };
        let redirect = reqwest::Url::parse(&redirect_target)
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
            saml_post,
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
        let directory_groups = match &self.directory {
            Some(directory) => Some(directory.resolve(pw_sso::directory::VerifiedInput::Saml(attributes))
                .await.map_err(|e| pw_sso::registry::ProviderError {
                    category: pw_sso::registry::ProviderErrorCategory::Mapping,
                    message: e.to_string(),
                })?),
            None => None,
        };
        let values_for = |claim: &str| {
            if let (pw_sso::directory::GROUP_CLAIM, Some(groups)) = (claim, &directory_groups) {
                return Ok((!groups.is_empty()).then(|| groups.clone()));
            }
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
                saml_logout: session.logout_subject().filter(|_| self.single_logout).and_then(|subject| {
                    let name = subject.name_id();
                    Some(pw_identity::SamlLogoutSubject {
                        name_id: name.value().to_owned(), format: name.format().map(|f| f.as_uri().to_owned()),
                        name_qualifier: name.name_qualifier().map(str::to_owned),
                        sp_name_qualifier: name.sp_name_qualifier().map(str::to_owned),
                        sp_provided_id: name.sp_provided_id().map(str::to_owned),
                        session_index: subject.session_index()?.as_str().to_owned(),
                    })
                }),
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
    fn saml_sp_metadata(&self) -> Option<&str> {
        Some(self.sp.metadata_xml())
    }
    async fn trust_expiry(&self) -> Option<pw_sso::registry::TrustExpiry> {
        Some(self.trust_expiry)
    }
    fn begin_logout(
        &self,
        request: pw_sso::registry::LogoutRequest,
    ) -> std::result::Result<Option<pw_sso::registry::LogoutStart>, pw_sso::registry::ProviderError> {
        if !self.single_logout { return Ok(None); }
        let Some(saved) = request.saml else {
            return Err(pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::State,
                message: "SAML logout subject is unavailable".into(),
            });
        };
        let name_id = opensaml::NameId::with_qualifiers(saved.name_id, saved.format.map(opensaml::NameIdFormat::Custom),
            saved.name_qualifier, saved.sp_name_qualifier, saved.sp_provided_id);
        let subject = opensaml::LogoutSubject::with_session_index(name_id,
            opensaml::SessionIndex::try_new(saved.session_index).map_err(saml_protocol_error)?);
        let relay = opensaml::RelayStateParam::try_from_option(Some(request.state))
            .map_err(saml_protocol_error)?;
        let started = self
            .sp
            .start_slo(
                &self.idp,
                subject,
                opensaml::StartSlo::redirect()
                    .relay_state(relay)
                    .apply_single_logout_generation_rules(),
            )
            .map_err(saml_protocol_error)?;
        let redirect = started.outbound.redirect_url().map_err(saml_protocol_error)?;
        let snap = started.pending.snapshot();
        Ok(Some(pw_sso::registry::LogoutStart {
            saml: Some(pw_sso::registry::PendingLogout {
                request_id: snap.id, peer: snap.peer_entity_id,
                issued_at: snap.issued_at.map(|t| t.as_str().to_owned()),
                expires_at: snap.expires_at.map(|t| t.as_str().to_owned()),
            }),
            redirect: reqwest::Url::parse(redirect).map_err(|_| pw_sso::registry::ProviderError {
                category: pw_sso::registry::ProviderErrorCategory::Protocol,
                message: "SAML logout endpoint is invalid".into(),
            })?,
        }))
    }
    fn finish_saml_logout(&self, saved: pw_sso::registry::PendingLogout, state: String, query: String) -> Result<()> {
        let deny = |_| Error::access_denied("invalid signed logout response");
        let relay = opensaml::RelayStateParam::try_from_option(Some(state)).map_err(deny)?;
        let mut snapshot = opensaml::PendingSnapshot::logout_request(saved.request_id, relay, saved.peer, opensaml::LogoutBinding::Redirect);
        snapshot.issued_at = saved.issued_at.map(opensaml::SamlInstant::try_new).transpose().map_err(deny)?;
        snapshot.expires_at = saved.expires_at.map(opensaml::SamlInstant::try_new).transpose().map_err(deny)?;
        let pending = opensaml::PendingLogoutRequest::from_snapshot(snapshot).map_err(deny)?;
        let verified = self.sp.finish_slo(&self.idp, &pending,
            opensaml::BrowserInput::<opensaml::LogoutResponse>::redirect(query),
            opensaml::SamlValidationContext::new(std::time::SystemTime::now(), opensaml::ReplayPolicy::DisabledForCompatibility)
        ).map_err(deny)?;
        if !verified.response().is_some_and(|r| r.status() == &opensaml::Status::success()) {
            return Err(Error::access_denied("upstream logout not confirmed"));
        }
        Ok(())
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
            saml_post: None,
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
                saml_logout: None,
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
pub(crate) fn validate_saml_signing_identity(certificate: &str, key: &str) -> Result<()> {
    let mut cert_reader = std::io::BufReader::new(certificate.as_bytes());
    let chain = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::bad_parameter("invalid SAML signing certificate PEM"))?;
    if chain.is_empty() {
        return Err(Error::bad_parameter("SAML signing certificate PEM is empty"));
    }
    let mut key_reader = std::io::BufReader::new(key.as_bytes());
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| Error::bad_parameter("invalid SAML signing key PEM"))?
        .ok_or_else(|| Error::bad_parameter("SAML signing key PEM is empty"))?;
    rustls::sign::CertifiedKey::from_der(
        chain,
        private_key,
        pw_tls::crypto_provider().as_ref(),
    )
    .map(|_| ())
    .map_err(|_| Error::access_denied("SAML signing key does not match its certificate"))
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
            let metadata = if let Some(inline) = &spec.metadata_xml {
                inline.clone()
            } else {
                let client = oidc::ProviderClient::new(spec.test_mode)?;
                client
                    .fetch_text(&spec.metadata_url, "SAML metadata endpoint")
                    .await?
            };
            let (certificates, mut trust_expiry) =
                valid_saml_pins(secrets.take_saml_metadata_pins())?;
            let metadata_policy = if spec.allow_metadata_other_canonicalization {
                opensaml::MetadataTrustPolicy::RequireSignatureAllowingOtherCanonicalization {
                    trusted_certificates: &certificates,
                }
            } else {
                opensaml::MetadataTrustPolicy::RequireSignature {
                    trusted_certificates: &certificates,
                }
            };
            let idp = opensaml::IdpDescriptor::from_metadata_xml_for(
                opensaml::EntityId::try_new(&spec.issuer).map_err(saml_configuration_error)?,
                &metadata,
                metadata_policy,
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
            let (key_name, cert_name) = match spec.signing_key_slot {
                pw_sso::resource::SamlSigningKeySlot::Current => {
                    ("signing_key", "signing_certificate_sp")
                }
                pw_sso::resource::SamlSigningKeySlot::Next => {
                    ("signing_key_next", "signing_certificate_sp_next")
                }
            };
            let mut credentials = opensaml::Credentials::default();
            match (secrets.get(key_name), secrets.get(cert_name)) {
                (Some(key), Some(certificate)) => {
                    validate_saml_signing_identity(certificate.expose(), key.expose())?;
                    let (_, sp_validity) =
                        valid_saml_pins(std::iter::once(certificate.expose().to_string()))?;
                    trust_expiry.not_after_unix = match (trust_expiry.not_after_unix, sp_validity.not_after_unix) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (None, other) | (other, None) => other,
                    };
                    credentials.signing_key = Some(opensaml::PrivateKeyPem::new(key.expose()));
                    credentials.signing_certificate =
                        Some(opensaml::CertificatePem::new(certificate.expose()));
                }
                (None, None) => {}
                _ => {
                    return Err(Error::bad_parameter(
                        "SAML signing key and certificate must be configured as a pair",
                    ));
                }
            }
            if let Some(key) = secrets.get("decryption_key") {
                credentials.decryption_key = Some(opensaml::PrivateKeyPem::new(key.expose()));
            }
            let encryption_requested = credentials.decryption_key.is_some();
            let mut validation = opensaml::SpValidationPolicy::compatibility();
            validation.audience = opensaml::AudienceValidationPolicy::Validate;
            validation.logout = opensaml::LogoutPolicy::recommended();
            validation.xml_signatures = opensaml::XmlSignatureProfile::ExcludeWeakAlgorithms;
            if spec.require_signed_assertions || encryption_requested {
                validation.assertions = opensaml::AssertionSignaturePolicy::RequireSigned;
            }
            let xml_policy = if encryption_requested {
                // The typed opensaml flow requires the key, rejects plaintext
                // responses, decrypts with bounded XML parsing, then verifies
                // the decrypted assertion's signature.
                validation.responses = opensaml::ResponseSignaturePolicy::RequireForEncryptedCbc;
                validation.xml_signatures = opensaml::XmlSignatureProfile::StrictRsaSha2;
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
                opensaml::EntityId::try_new(spec.sp_entity_id()).map_err(saml_configuration_error)?,
            )
            .expected_audience(spec.audience.clone())
            .acs_endpoint(
                opensaml::AcsEndpoint::post(&spec.assertion_consumer_url)
                    .map_err(saml_configuration_error)?,
            )
            .credentials(credentials)
            .validation(validation)
            .xml(xml_policy);
            let single_logout = resource.logout_policy == pw_sso::resource::LogoutPolicy::SamlSingleLogout;
            let sp_config = if single_logout {
                let base = spec.assertion_consumer_url.strip_suffix("/callback")
                    .ok_or_else(|| Error::bad_parameter("SAML logout requires a registered ACS callback"))?;
                if idp.metadata().get_single_logout_service(opensaml::constants::Binding::Redirect).is_none() {
                    return Err(Error::bad_parameter("IdP metadata lacks a Redirect SingleLogoutService"));
                }
                sp_config.slo_endpoint(opensaml::SloEndpoint::redirect(format!("{base}/logout")).map_err(saml_configuration_error)?)
            } else { sp_config };
            let sp_config = if spec.use_email_name_id {
                sp_config.name_id_format(opensaml::NameIdFormat::EmailAddress)
            } else {
                sp_config
            }
            .build()
            .map_err(saml_configuration_error)?;
            let request_binding = match spec.request_binding {
                pw_sso::resource::SamlBinding::HttpPost => opensaml::SsoRequestBinding::Post,
                pw_sso::resource::SamlBinding::HttpRedirect => opensaml::SsoRequestBinding::Redirect,
            };
            let sp = opensaml::Saml::sp(sp_config).map_err(saml_configuration_error)?;
            return Ok(Arc::new(SamlConnector {
                directory: pw_sso::directory::DirectoryResolver::build(spec.directory.as_ref(), &secrets)?,
                required_authn_context: spec.required_authn_context.clone(),
                authn_context_comparison: match spec.authn_context_comparison {
                    pw_sso::resource::SamlAuthnContextComparison::Exact => opensaml::AuthnContextComparison::Exact,
                    pw_sso::resource::SamlAuthnContextComparison::Minimum => opensaml::AuthnContextComparison::Minimum,
                    pw_sso::resource::SamlAuthnContextComparison::Maximum => opensaml::AuthnContextComparison::Maximum,
                    pw_sso::resource::SamlAuthnContextComparison::Better => opensaml::AuthnContextComparison::Better,
                },
                request_binding,
                single_logout,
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
        use pw_sso::resource::OidcClientAuthentication as Method;
        let (spec, enrolled_method) = match &resource.spec {
            pw_sso::resource::SsoConnectorSpec::Oidc(spec) => {
                (spec, spec.token_endpoint_auth_method.as_ref())
            }
            pw_sso::resource::SsoConnectorSpec::OktaOidc(spec) => (
                &spec.oidc,
                Some(&spec.client_authentication),
            ),
            _ => {
                return Err(Error::bad_parameter(
                    "connector protocol provider is not installed",
                ));
            }
        };
        let client = oidc::ProviderClient::new(spec.test_mode)?;
        let mut client_authentication = match enrolled_method {
            Some(Method::ClientSecretBasic) => oidc::ClientAuthentication::ClientSecretBasic,
            _ => oidc::ClientAuthentication::ClientSecretPost,
        };
        let mut endpoints = match &spec.endpoints {
            Some(endpoints) => OidcEndpoints {
                authorization_endpoint: endpoints.authorization.clone(),
                token_endpoint: endpoints.token.clone(),
                jwks_uri: endpoints.jwks.clone(),
                userinfo_endpoint: endpoints.userinfo.clone(),
                end_session_endpoint: None,
            },
            None => {
                let discovery = client.discover(&spec.issuer).await?;
                let advertised = &discovery.token_endpoint_auth_methods;
                if enrolled_method.is_none() && !advertised.iter().any(|m| m == "client_secret_post")
                    && advertised.iter().any(|m| m == "client_secret_basic") {
                    client_authentication = oidc::ClientAuthentication::ClientSecretBasic;
                }
                if let Some(mfa) = &spec.mfa {
                    let expected = match mfa.client_authentication { Method::ClientSecretBasic => "client_secret_basic", Method::ClientSecretPost => "client_secret_post" };
                    if !advertised.is_empty() && !advertised.iter().any(|m| m == expected) {
                        return Err(Error::bad_parameter("MFA client authentication is not advertised"));
                    }
                }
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
        // Entra advertises a Graph UserInfo endpoint even when no UserInfo claims are requested.
        // Do not enroll or contact that additional origin implicitly.
        if spec.userinfo.is_none() && spec.directory.as_ref().is_some_and(|directory|
            matches!(directory.provider, pw_sso::directory::DirectoryProvider::Entra(_))) {
            endpoints.userinfo_endpoint = None;
        }
        // Google publishes its OIDC endpoints across several origins. A verified Workspace
        // enrollment may use those exact endpoints, not arbitrary cross-origin discovery.
        let google_discovery = spec.endpoints.is_none()
            && spec.directory.as_ref().is_some_and(|d| matches!(d.provider, pw_sso::directory::DirectoryProvider::Workspace(_)));
        if google_discovery && !(endpoints.authorization_endpoint == "https://accounts.google.com/o/oauth2/v2/auth"
            && endpoints.token_endpoint == "https://oauth2.googleapis.com/token"
            && endpoints.jwks_uri == "https://www.googleapis.com/oauth2/v3/certs"
            && endpoints.userinfo_endpoint.as_deref().is_none_or(|uri| uri == "https://openidconnect.googleapis.com/v1/userinfo")
            && endpoints.end_session_endpoint.is_none()) {
            return Err(Error::bad_parameter("unexpected Workspace discovery endpoint"));
        }
        if spec.userinfo.as_ref().is_some_and(|info| Some(&info.endpoint) != endpoints.userinfo_endpoint.as_ref()) {
            return Err(Error::bad_parameter("UserInfo must match the enrolled provider endpoint"));
        }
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
            directory: pw_sso::directory::DirectoryResolver::build(spec.directory.as_ref(), &secrets)?,
            name: resource.name.clone(),
            issuer: spec.issuer.clone(),
            client_id: spec.client_id.clone(),
            client_secret: client_secret.expose().to_string(),
            client_authentication,
            redirect_uri: spec.redirect_uri.clone(),
            callback_uris: spec.callback_uris.iter().cloned().collect(),
            cli_return_uris: spec.cli_return_uris.iter().cloned().collect(),
            post_logout_redirect_uris: spec.post_logout_redirect_uris.iter().cloned().collect(),
            scopes: spec.scopes.join(" "),
            endpoints,
            username_claim: spec.username_claim.clone(),
            stable_subject_claim: spec.stable_subject_claim.clone(),
            verified_email_claim: spec.verified_email_claim.clone(),
            cap_by_evidence_expiry: resource.cap_by_evidence_expiry,
            enrolled_endpoints: spec.endpoints.is_some() || google_discovery,
            mapping_claims: spec
                .mappings
                .iter()
                .map(|mapping| mapping.claim.clone())
                .chain(spec.verified_email_claim.iter().cloned())
                .chain(spec.trait_allowlist.iter().cloned())
                .chain(spec.userinfo.iter().flat_map(|u| u.mapped_claims.iter().cloned()))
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
            max_age_secs: spec.max_age_secs,
            prompt: spec.prompt.clone(),
            userinfo: spec.userinfo.clone(),
            request_signer: spec.request_object.as_ref().map(|profile| {
                let load = |kid: &str, field: &str| {
                    let secret = secrets.get(field).ok_or_else(|| Error::bad_parameter("missing request signing key"))?;
                    oidc::RequestSigner::new(kid, &profile.algorithm, secret.expose())
                };
                let current = load(&profile.key_id, "request_object_signing_secret")?;
                match &profile.next_key_id {
                    Some(kid) => {
                        let next = load(kid, "request_object_signing_secret_next")?;
                        Ok::<_, Error>(if profile.use_next { next } else { current })
                    }
                    None => Ok(current),
                }
            }).transpose()?,
            mfa_client_id: spec.mfa.as_ref().map(|mfa| mfa.client_id.clone()),
            mfa_client_secret: secrets
                .get("mfa_client_secret")
                .map(|secret| secret.expose().to_string()),
            mfa_client_authentication: spec.mfa.as_ref().map(|mfa| match mfa.client_authentication {
                pw_sso::resource::OidcClientAuthentication::ClientSecretBasic => oidc::ClientAuthentication::ClientSecretBasic,
                pw_sso::resource::OidcClientAuthentication::ClientSecretPost => oidc::ClientAuthentication::ClientSecretPost,
            }).unwrap_or(client_authentication),
            mfa_required_acr: spec.mfa.as_ref().map(|mfa| mfa.required_acr.clone()).unwrap_or_default(),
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
        endpoints.userinfo_endpoint.as_deref(),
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
            userinfo_endpoint: None,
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
                redirect_uri: None,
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
