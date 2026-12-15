use crate::resource::{SecretRef, SsoConnectorResource, SsoConnectorSpec, SsoConnectorSummary};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use pw_audit::{Log, ReleaseRef};
use pw_backend::authority::{
    AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch, CacheState,
    CONTINUITY_DEADLINE,
};
use pw_backend::{Backend, Condition, Event, Item};
use pw_errs::{Error, Result};
use pw_identity::Traits;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorAuthority {
    pub resource: SsoConnectorResource,
    pub check: Condition,
    pub managed_owner: Option<String>,
    pub material_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredConnector {
    pub resource: SsoConnectorResource,
    pub release_ref: ReleaseRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_owner: Option<String>,
    /// Digest of immutable resource, resolved local material, and provider trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_digest: Option<[u8; 32]>,
}

/// Reads only connectors whose publication was durably accepted by the bound audit log.
pub struct ConnectorStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}

impl ConnectorStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is not bound to connector backend",
            ));
        }
        Ok(Self { backend, audit })
    }

    async fn accepted(&self,item:Item,expected_name:Option<&str>,roles:&BTreeSet<String>) -> Result<ConnectorAuthority> {
        let authority=self.accepted_publication(item,expected_name).await?;
        if authority.resource.enabled { authority.resource.validate(roles)?; }
        Ok(authority)
    }
    async fn accepted_publication(&self,item:Item,expected_name:Option<&str>)->Result<ConnectorAuthority>{
        let name = item
            .key
            .strip_prefix(SSO_CONNECTOR_PREFIX)
            .ok_or_else(|| Error::access_denied("connector key outside namespace"))?;
        if expected_name.is_some_and(|expected| expected != name) {
            return Err(Error::access_denied(
                "connector key does not match requested name",
            ));
        }
        let stored: StoredConnector = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("connector is not an accepted envelope"))?;
        if stored.resource.name != name {
            return Err(Error::access_denied("connector coordinates mismatch"));
        }
        let receipt = self.audit.check_release(&stored.release_ref).await?;
        if receipt.operation_id != stored.release_ref.operation_id
            || receipt.phase != stored.release_ref.phase
            || receipt.committed_revision != item.revision
        {
            return Err(Error::access_denied(
                "connector publication revision mismatch",
            ));
        }
        if let Some(owner) = &stored.managed_owner {
            if owner.trim().is_empty() || !owner.starts_with("/okta/integrations/") {
                return Err(Error::access_denied("connector managed owner is invalid"));
            }
        }
        Ok(ConnectorAuthority {
            resource: stored.resource,
            check: Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
            managed_owner: stored.managed_owner,
            material_digest: stored.material_digest,
        })
    }

    pub async fn get(
        &self,
        name: &str,
        roles: &BTreeSet<String>,
    ) -> Result<Option<ConnectorAuthority>> {
        let entry=self.get_publication(name).await?;
        if let Some(authority)=&entry { authority.resource.validate(roles)?; }
        Ok(entry)
    }

    /// Authenticated publication for withdrawal and revision comparison, never for login admission.
    pub async fn get_publication(&self,name:&str)->Result<Option<ConnectorAuthority>> {
        match self.backend.get(&format!("{SSO_CONNECTOR_PREFIX}{name}")).await
        {
            Ok(item) => Ok(Some(self.accepted_publication(item,Some(name)).await?)),
            Err(Error::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn list(&self, roles: &BTreeSet<String>) -> Result<Vec<ConnectorAuthority>> {
        let mut result = Vec::new();
        for item in self
            .backend
            .get_range(SSO_CONNECTOR_PREFIX, SSO_CONNECTOR_END, 0)
            .await?
        {
            result.push(self.accepted(item,None,roles).await?);
        }
        Ok(result)
    }
}

pub const SSO_CONNECTOR_PREFIX: &str = "/sso/connectors/";
pub const SSO_CONNECTOR_END: &str = "/sso/connectors0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlRequest {
    /// SAML request identifier checked against the response InResponseTo.
    pub in_response_to: String,
    pub peer_entity_id: String,
    pub expected_binding: String,
    pub request_binding: Option<String>,
    pub acs_url: String,
    pub acs_binding: String,
    pub acs_index: Option<u16>,
    pub acs_is_default: bool,
    /// Durable transaction creation time used to reject pre-request authentication.
    #[serde(default)]
    pub created_at_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginLogin {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
    /// The callback selected for this request, if the provider supports
    /// multiple registered callbacks.
    pub return_to: Option<String>,
}

/// A browser form used for SAML HTTP-POST request binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlPostForm {
    pub action: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// Redirect target for HTTP-Redirect providers (and the form action for
    /// legacy callers that do not inspect `saml_post`).
    pub redirect: Url,
    pub state_cookie: Option<String>,
    pub saml_request: Option<SamlRequest>,
    pub saml_post: Option<SamlPostForm>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackInput {
    pub state: String,
    pub code: Option<String>,
    pub error: Option<String>,
    pub expected_nonce: Option<String>,
    pub pkce_verifier: Option<String>,
    /// The exact callback URI selected when this transaction was created.
    /// Providers must use this value for token exchange; it is never taken
    /// from an untrusted callback request.
    pub redirect_uri: Option<String>,
    pub saml_request: Option<SamlRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthContext {
    pub methods: Vec<String>,
    pub provider_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml_logout: Option<pw_identity::SamlLogoutSubject>,
    /// Collision-resistant binding to the verified upstream subject.
    #[serde(default)]
    pub oidc_subject_binding: Option<String>,
    /// Issuer namespace for the stable subject, retained separately from username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Immutable provider subject; absent for legacy or label-only SAML profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_until_unix: Option<u64>,
    #[serde(default)]
    pub workforce_upstream_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshAuthentication {
    pub username: String,
    pub subject_binding: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authentication {
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub auth_context: AuthContext,
    pub connector: String,
    /// Sanitized evaluator explanation for candidate diagnostics; never provider claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_explanation: Option<crate::transaction::MappingExplanation>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProviderErrorCategory {
    Configuration,
    State,
    UpstreamDenied,
    UpstreamUnavailable,
    RestrictedVisibility,
    RateLimited,
    Protocol,
    Token,
    Mapping,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub category: ProviderErrorCategory,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticReport {
    pub connector: String,
    pub passed: bool,
    pub category: Option<ProviderErrorCategory>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TrustExpiry {
    pub not_before_unix: Option<u64>,
    pub not_after_unix: Option<u64>,
    pub signing_key_expires_at_unix: Option<u64>,
}
/// Authenticated upstream logout material bound to the local session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    /// Fixed, pre-registered browser destination; never accept an arbitrary return URL.
    pub post_logout_redirect_uri: Option<String>,
    /// OIDC client identifier, when the provider requires it without a token hint.
    pub client_id: Option<String>,
    /// Obtained from the signed login assertion, never the caller.
    pub saml: Option<pw_identity::SamlLogoutSubject>,
    /// Single-use browser correlation value.
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutStart {
    pub redirect: reqwest::Url,
    pub saml: Option<PendingLogout>,
}

/// Persist only correlation fields, not assertions, NameIDs or provider credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLogout {
    pub request_id: String,
    pub peer: String,
    pub issued_at: Option<String>,
    pub expires_at: Option<String>,
}

#[async_trait]
pub trait SsoProvider: Send + Sync {
    async fn begin(&self, request: BeginLogin) -> std::result::Result<LoginStart, ProviderError>;
    async fn complete(
        &self,
        callback: CallbackInput,
    ) -> std::result::Result<Authentication, ProviderError>;
    /// Select an exact, registered callback for a new transaction.
    fn select_callback_uri(
        &self,
        requested: Option<&str>,
    ) -> std::result::Result<Option<String>, ProviderError> {
        if requested.is_some() {
            return Err(ProviderError { category: ProviderErrorCategory::Configuration,
                message: "provider does not support callback selection".into() });
        }
        Ok(None)
    }
    async fn begin_step_up(
        &self,
        _request: BeginLogin,
    ) -> std::result::Result<LoginStart, ProviderError> {
        Err(ProviderError {
            category: ProviderErrorCategory::Protocol,
            message: "provider does not support step-up authentication".to_string(),
        })
    }
    async fn complete_step_up(
        &self,
        _callback: CallbackInput,
        _started_at_unix: u64,
    ) -> std::result::Result<FreshAuthentication, ProviderError> {
        Err(ProviderError {
            category: ProviderErrorCategory::Protocol,
            message: "provider does not support step-up authentication".to_string(),
        })
    }
    /// Digest of static step-up policy, excluding live signing keys and secrets.
    async fn step_up_policy_digest(&self) -> Result<[u8; 32]> {
        Err(Error::bad_parameter("provider does not support step-up policy"))
    }
    async fn diagnose(&self) -> DiagnosticReport;
    /// Verified trust certificate validity window; `None` means expiry is unknown.
    async fn trust_expiry(&self) -> Option<TrustExpiry> {
        None
    }
    /// Identity of the effective upstream trust used by a managed candidate,
    /// independent of configured secret references and the local role policy.
    async fn candidate_trust_digest(&self) -> Result<ring::digest::Digest> {
        Err(Error::bad_parameter("provider does not support managed candidate tests"))
    }
    /// Validate an exact registered callback selected for this transaction.
    fn validate_callback_uri(&self, requested: Option<&str>) -> bool {
        requested.is_none()
    }
    /// Validate an exact post-login return destination for CLI clients.
    /// This is distinct from the provider callback and never carries bearer
    /// credentials.
    fn validate_cli_return_uri(&self, requested: Option<&str>) -> bool {
        requested.is_none()
    }
    fn select_cli_return_uri(
        &self,
        requested: Option<&str>,
    ) -> std::result::Result<Option<String>, ProviderError> {
        if requested.is_some() {
            return Err(ProviderError {
                category: ProviderErrorCategory::Configuration,
                message: "provider does not support CLI return destinations".to_string(),
            });
        }
        Ok(None)
    }
    fn logout_redirect(&self) -> Option<Url> {
        None
    }
    /// Registered browser destination for the provider's logout response.
    fn logout_return_uri(&self) -> Option<String> {
        None
    }

    /// Generated public SAML SP metadata, when this provider is SAML.
    fn saml_sp_metadata(&self) -> Option<&str> {
        None
    }

    fn finish_saml_logout(&self, _pending: PendingLogout, _state: String, _query: String) -> Result<()> {
        Err(Error::access_denied("connector does not verify SAML logout"))
    }

    /// Begin an authenticated, correlated upstream logout after local revocation.
    fn begin_logout(&self, request: LogoutRequest) -> std::result::Result<Option<LogoutStart>, ProviderError> {
        let Some(mut redirect) = self.logout_redirect() else { return Ok(None) };
        {
            let mut query = redirect.query_pairs_mut();
            if let Some(uri) = request.post_logout_redirect_uri.as_deref() {
                query.append_pair("post_logout_redirect_uri", uri);
            }
            query.append_pair("state", &request.state);
            if let Some(client_id) = request.client_id.as_deref() {
                query.append_pair("client_id", client_id);
            }
        }
        Ok(Some(LogoutStart { redirect, saml: None }))
    }
}


#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSecret(String);

impl ResolvedSecret {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() {
            return Err(Error::bad_parameter("resolved connector secret is empty"));
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResolvedSecret(\"***\")")
    }
}

#[async_trait]
pub trait SecretResolver: Send + Sync {
    async fn resolve(&self, reference: &SecretRef) -> Result<ResolvedSecret>;
}

pub struct SecretMapResolver {
    values: BTreeMap<String, ResolvedSecret>,
}

impl SecretMapResolver {
    pub fn new(values: impl IntoIterator<Item = (String, String)>) -> Result<Self> {
        let mut resolved = BTreeMap::new();
        for (reference, value) in values {
            resolved.insert(reference, ResolvedSecret::new(value)?);
        }
        Ok(Self { values: resolved })
    }
}

#[async_trait]
impl SecretResolver for SecretMapResolver {
    async fn resolve(&self, reference: &SecretRef) -> Result<ResolvedSecret> {
        if let Some(secret) = self.values.get(reference.expose_ref()) {
            return Ok(secret.clone());
        }
        let variable = reference
            .expose_ref()
            .strip_prefix("env:")
            .ok_or_else(|| Error::bad_parameter("unknown connector secret reference"))?;
        let value = std::env::var(variable)
            .map_err(|_| Error::bad_parameter("connector secret environment variable is unset"))?;
        ResolvedSecret::new(value)
    }
}

#[async_trait]
pub trait ProviderFactory: Send + Sync {
    async fn build(
        &self,
        resource: &SsoConnectorResource,
        secrets: ResolvedConnectorSecrets,
    ) -> Result<Arc<dyn SsoProvider>>;
}

#[derive(Clone, Default)]
pub struct ResolvedConnectorSecrets {
    values: BTreeMap<&'static str, ResolvedSecret>,
    saml_metadata_pins: Vec<ResolvedSecret>,
}

impl ResolvedConnectorSecrets {
    pub fn get(&self, field: &str) -> Option<&ResolvedSecret> {
        self.values.get(field)
    }

    pub fn take_saml_metadata_pins(&mut self) -> impl ExactSizeIterator<Item = String> + '_ {
        self.saml_metadata_pins.drain(..).map(|pin| pin.0)
    }

    async fn for_resource(
        resource: &SsoConnectorResource,
        resolver: &dyn SecretResolver,
    ) -> Result<Self> {
        let mut saml_metadata_pins = Vec::new();
        let references: Vec<(&str, &SecretRef)> = match &resource.spec {
            SsoConnectorSpec::Oidc(spec) => {
                let mut refs = vec![("client_secret", &spec.client_secret)];
                if let Some(request) = &spec.request_object {
                    refs.push(("request_object_signing_secret", &request.signing_secret));
                    if let Some(next) = &request.signing_secret_next {
                        refs.push(("request_object_signing_secret_next", next));
                    }
                }
                if let Some(mfa) = &spec.mfa {
                    refs.push(("mfa_client_secret", &mfa.client_secret));
                }
                refs
            }
            SsoConnectorSpec::OktaOidc(spec) => {
                vec![("client_secret", &spec.oidc.client_secret)]
            }
            SsoConnectorSpec::Github(spec) => vec![("client_secret", &spec.client_secret)],
            SsoConnectorSpec::Saml(spec) => {
                let mut refs = Vec::new();
                saml_metadata_pins.reserve_exact(spec.signing_certificates.len());
                for reference in &spec.signing_certificates {
                    let pin = resolver.resolve(reference).await.map_err(|_| {
                        Error::bad_parameter(format!(
                            "connector '{}' has an unresolved metadata certificate reference",
                            resource.name
                        ))
                    })?;
                    saml_metadata_pins.push(pin);
                }
                if let Some(reference) = &spec.signing_key {
                    refs.push(("signing_key", reference));
                }
                if let Some(reference) = &spec.signing_certificate {
                    refs.push(("signing_certificate_sp", reference));
                }
                if let Some(reference) = &spec.signing_key_next {
                    refs.push(("signing_key_next", reference));
                }
                if let Some(reference) = &spec.signing_certificate_next {
                    refs.push(("signing_certificate_sp_next", reference));
                }
                if let Some(reference) = &spec.decryption_key {
                    refs.push(("decryption_key", reference));
                }
                refs
            }
        };
        let mut values = BTreeMap::new();
        let directory = match &resource.spec {
            SsoConnectorSpec::Oidc(s) => s.directory.as_ref(),
            SsoConnectorSpec::Saml(s) => s.directory.as_ref(),
            _ => None,
        };
        for (field, reference) in references.into_iter().chain(
            directory.map(|d| ("directory_credential", d.credential()))
        ) {
            let secret = resolver.resolve(reference).await.map_err(|_| {
                Error::bad_parameter(format!(
                    "connector '{}' has an unresolved {field} reference",
                    resource.name
                ))
            })?;
            values.insert(field, secret);
        }
        Ok(Self { values, saml_metadata_pins })
    }
}

/// Digest shared by candidate verification and live provider snapshots.
/// Revision and enabled are intentionally excluded; logout policy and effective
/// provider logout endpoint remain part of the immutable authentication material.
async fn build_measured(
    factory: &dyn ProviderFactory,
    resource: &SsoConnectorResource,
    secrets: ResolvedConnectorSecrets,
) -> Result<(Arc<dyn SsoProvider>, ring::digest::Digest)> {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut field = |value: &[u8]| {
        hash.update(&(value.len() as u64).to_be_bytes());
        hash.update(value);
    };
    field(b"pathwarden/provider-material/v3");
    field(&serde_json::to_vec(&(resource.schema_version, &resource.name, &resource.logout_policy, &resource.spec))
        .map_err(|_| Error::internal("encode connector material"))?);
    // Keep the legacy digest byte-for-byte stable when login rules are absent.
    // Rules are opt-in material and therefore only enter the fingerprint when present.
    if let Some(rules) = &resource.login_rules {
        field(b"login-rules/v1");
        field(&serde_json::to_vec(rules).map_err(|_| Error::internal("encode login rules"))?);
    }
    for (name, value) in &secrets.values {
        field(name.as_bytes());
        field(value.expose().as_bytes());
    }
    for pin in &secrets.saml_metadata_pins {
        field(pin.expose().as_bytes());
    }
    let provider = factory.build(resource, secrets).await?;
    field(provider.candidate_trust_digest().await?.as_ref());
    if let Some(logout) = provider.logout_redirect() {
        field(logout.as_str().as_bytes());
    }
    // Preserve the v3 measurement for unmodified connectors. An opt-in lifetime
    // or evidence-policy change must invalidate a previously tested candidate.
    if let Some(seconds) = resource.credential_ttl_secs {
        field(b"credential-authority/v1");
        field(&seconds.to_be_bytes());
        field(&[u8::from(resource.cap_by_evidence_expiry)]);
    }
    Ok((provider, hash.finish()))
}

pub struct ProviderAuthority {
    pub provider: Arc<dyn SsoProvider>,
    pub checks: AdmissionChecks,
    /// Durable managed integration owner, when this connector is workforce-managed.
    pub managed_owner: Option<String>,
}

/// Built only by the running registry. The binding includes the resolved local
/// key material, so changing an environment reference's value during a test
/// invalidates the browser transaction even if the draft revision is unchanged.
pub struct CandidateVerifier {
    pub(crate) authority: ProviderAuthority,
    backend: Arc<dyn Backend>,
    material: ring::digest::Digest,
}

impl CandidateVerifier {
    pub fn select_callback_uri(&self, requested: Option<&str>) -> std::result::Result<Option<String>, ProviderError> {
        self.authority.provider.select_callback_uri(requested)
    }

    pub async fn saml_sp_metadata(self) -> Result<String> {
        let ProviderAuthority { provider, checks, .. } = self.authority;
        let backend = self.backend;
        checks.commit(|conditions| async move {
            let metadata = provider
                .saml_sp_metadata()
                .ok_or_else(|| Error::bad_parameter("connector does not provide SAML metadata"))?
                .to_owned();
            backend.watermark(&conditions).await?;
            Ok(metadata)
        }).await
    }
    pub fn binding(&self, actor_binding: &str) -> String {
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        hash.update(self.material.as_ref());
        hash.update(actor_binding.as_bytes());
        hex::encode(hash.finish())
    }

    /// Stable digest of the candidate resource and resolved trust/secret material.
    pub fn material_digest(&self) -> [u8; 32] {
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(self.material.as_ref());
        digest
    }

    /// Fence the registry continuity lease and draft predicates in the activation commit.
    pub fn into_checks(self) -> AdmissionChecks {
        self.authority.checks
    }

    pub async fn begin(self, input: BeginLogin) -> Result<LoginStart> {
        let ProviderAuthority { provider, checks, .. } = self.authority;
        checks.commit(|conditions| async move {
            let login = provider.begin(input).await
                .map_err(|_| Error::access_denied("candidate provider refused test"))?;
            self.backend.watermark(&conditions).await?;
            Ok(login)
        }).await
    }
}

struct ProviderEntry {
    summary: SsoConnectorSummary,
    provider: Arc<dyn SsoProvider>,
    check: Option<Condition>,
}
#[derive(Default)]
pub struct ProviderSnapshot {
    entries: BTreeMap<String, ProviderEntry>,
}

impl ProviderSnapshot {
    pub fn summaries(&self) -> Vec<SsoConnectorSummary> {
        self.entries
            .values()
            .map(|entry| entry.summary.clone())
            .collect()
    }

    pub fn revision(&self, name: &str) -> Option<u64> {
        self.entries.get(name).map(|entry| entry.summary.revision)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

struct AuthoritySource {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    roles: BTreeSet<String>,
    static_names: BTreeSet<String>,
    resolver: Arc<dyn SecretResolver>,
    factory: Arc<dyn ProviderFactory>,
}

/// Redacted, bounded status for one configured connector. No identities or secret values are
/// retained. The registry is the sole writer and publishes a clone to health/metrics consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectorHealth {
    pub connector: String,
    pub available: bool,
    /// `static`, `backend`, or `managed`; this is deliberately not inferred from names.
    pub ownership: String,
    pub managed_owner: Option<String>,
    pub failed_stage: Option<String>,
    pub last_success_unix: Option<u64>,
    pub last_verification_unix: Option<u64>,
    pub material_drift: bool,
    pub pin_expires_at_unix: Option<u64>,
    pub key_expires_at_unix: Option<u64>,
    pub expiry_warning: bool,
    /// Bounded stage counters and cumulative milliseconds; stage names are registry constants.
    pub stage_counts: BTreeMap<String, u64>,
    pub stage_latency_ms: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct RegistryHealth {
    pub connectors: Vec<ConnectorHealth>,
}

#[derive(Debug, Clone, Default)]
struct HealthState(BTreeMap<String, ConnectorHealth>);

impl HealthState {
    fn snapshot(&self) -> RegistryHealth {
        RegistryHealth {
            connectors: self.0.values().cloned().collect(),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
fn record_stage(record: &mut ConnectorHealth, stage: &'static str, elapsed: std::time::Duration) {
    *record.stage_counts.entry(stage.to_string()).or_insert(0) += 1;
    *record
        .stage_latency_ms
        .entry(stage.to_string())
        .or_insert(0) += elapsed.as_millis().min(u64::MAX as u128) as u64;
}


pub struct ProviderRegistry {
    snapshot: Arc<ArcSwap<ProviderSnapshot>>,
    status: AuthorityStatus,
    health: Arc<Mutex<HealthState>>,
    source: std::sync::OnceLock<AuthoritySource>,
    monitor: std::sync::OnceLock<AuthorityTask>,
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self {
            snapshot: Arc::new(ArcSwap::from_pointee(ProviderSnapshot::default())),
            status: AuthorityStatus::default(),
            health: Arc::new(Mutex::new(HealthState::default())),
            source: std::sync::OnceLock::new(),
            monitor: std::sync::OnceLock::new(),
        }
    }

    pub fn health(&self) -> RegistryHealth {
        self.health
            .lock()
            .map_or_else(|_| RegistryHealth::default(), |state| state.snapshot())
    }

    pub fn clear(&self) {
        self.snapshot.store(Arc::new(ProviderSnapshot::default()));
    }

    pub fn snapshot(&self) -> Arc<ProviderSnapshot> {
        self.snapshot.load_full()
    }

    pub fn cache_state(&self) -> CacheState {
        self.status.state()
    }
    pub async fn wait_ready(&self) -> Result<pw_backend::authority::ContinuityLease> {
        self.status.wait_ready().await
    }

    /// Return a provider only after freshly validating its accepted backend row (or the
    /// absence of a colliding backend row for static configuration).
    pub async fn provider_authority(
        &self,
        name: &str,
        logical_revision: u64,
    ) -> Result<ProviderAuthority> {
        let lease = self.status.lease()?;
        let source = self
            .source
            .get()
            .ok_or_else(|| Error::unavailable("SSO provider authority is not started"))?;
        let (provider, expected_check) = {
            let snapshot = self.snapshot.load();
            let entry = snapshot
                .entries
                .get(name)
                .ok_or_else(|| Error::access_denied("SSO connector is not active"))?;
            if entry.summary.revision != logical_revision {
                return Err(Error::access_denied(
                    "SSO connector revision is no longer active",
                ));
            }
            (entry.provider.clone(), entry.check.clone())
        };
        if provider.trust_expiry().await.is_some_and(|e| e.not_after_unix.into_iter().chain(e.signing_key_expires_at_unix).any(|t|t<=unix_now())) { return Err(Error::access_denied("connector verifier trust expired")); }
        let key = format!("{SSO_CONNECTOR_PREFIX}{name}");
        let (condition, managed_owner) = lease
            .guard(async {
                let condition = match &expected_check {
                    Some(expected) => {
                        let item = source.backend.get(&key).await?;
                        let accepted =
                            ConnectorStore::new(source.backend.clone(), source.audit.clone())?
                                .accepted(item, Some(name), &source.roles)
                                .await?;
                        if accepted.resource.revision != logical_revision
                            || &accepted.check != expected
                        {
                            return Err(Error::access_denied("SSO connector authority changed"));
                        }
                        (accepted.check, accepted.managed_owner)
                    }
                    None => match source.backend.get(&key).await {
                        Ok(_) => {
                            return Err(Error::access_denied(
                                "static SSO connector collides with backend",
                            ))
                        }
                        Err(Error::NotFound(_)) => (Condition::Absent { key }, None),
                        Err(error) => return Err(error),
                    },
                };
                Ok(condition)
            })
            .await?;
        Ok(ProviderAuthority {
            provider,
            managed_owner,
            checks: AdmissionChecks::new(vec![condition], lease),
        })
    }

    /// Build the verifier for an immutable, unactivated resource using the
    /// server-owned resolver and factory. Callers cannot inject a provider.
    pub async fn candidate_provider_authority(
        &self,
        backend: &Arc<dyn Backend>,
        resource: &SsoConnectorResource,
        mut checks: AdmissionChecks,
    ) -> Result<CandidateVerifier> {
        let lease = self.status.lease()?;
        let source = self
            .source
            .get()
            .ok_or_else(|| Error::unavailable("SSO provider authority is not started"))?;
        if !Arc::ptr_eq(&source.backend, backend) {
            return Err(Error::access_denied("candidate registry authority mismatch"));
        }
        resource.validate(&source.roles)?;
        checks.extend(AdmissionChecks::new(Vec::new(), lease));
        let secrets = ResolvedConnectorSecrets::for_resource(resource, source.resolver.as_ref()).await?;
        let (provider, material) = build_measured(source.factory.as_ref(), resource, secrets).await?;
        Ok(CandidateVerifier {
            authority: ProviderAuthority { provider, checks, managed_owner: None },
            backend: backend.clone(),
            material,
        })
    }
    async fn build_snapshot(
        static_resources: &[SsoConnectorResource],
        backend_resources: &BTreeMap<String, ConnectorAuthority>,
        existing_roles: &BTreeSet<String>,
        resolver: &dyn SecretResolver,
        factory: &dyn ProviderFactory,
        health: &Mutex<HealthState>,
    ) -> Result<ProviderSnapshot> {
        let static_names: BTreeSet<&str> =
            static_resources.iter().map(|r| r.name.as_str()).collect();
        if let Some(conflict) = backend_resources
            .values()
            .find(|a| static_names.contains(a.resource.name.as_str()))
        {
            return Err(Error::bad_parameter(format!(
                "SSO connector '{}' exists in both static and backend sources",
                conflict.resource.name
            )));
        }
        let mut resources = static_resources.to_vec();
        resources.extend(
            backend_resources
                .values()
                .filter(|a| a.resource.enabled)
                .map(|a| a.resource.clone()),
        );
        crate::resource::validate_resources(&resources, existing_roles)?;
        let configured_names: BTreeSet<String> = resources
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.name.clone())
            .collect();
        if let Ok(mut state) = health.lock() {
            state.0.retain(|name, _| configured_names.contains(name));
        }
        use futures::{stream::FuturesUnordered, StreamExt};
        let mut builds = FuturesUnordered::new();
        for resource in resources.into_iter().filter(|r| r.enabled) {
            builds.push(async move {
                let authority = backend_resources.get(&resource.name);
                let check = authority.map(|a| a.check.clone());
                let ownership = match authority {
                    Some(a) if a.managed_owner.is_some() => "managed",
                    Some(_) => "backend",
                    None => "static",
                };
                let previous = health
                    .lock()
                    .ok()
                    .and_then(|state| state.0.get(&resource.name).cloned());
                let mut record = previous.unwrap_or_else(|| ConnectorHealth {
                    connector: resource.name.clone(),
                    available: false,
                    ownership: ownership.to_string(),
                    managed_owner: None,
                    failed_stage: None,
                    last_success_unix: None,
                    last_verification_unix: None,
                    material_drift: false,
                    pin_expires_at_unix: None,
                    key_expires_at_unix: None,
                    expiry_warning: false,
                    stage_counts: BTreeMap::new(),
                    stage_latency_ms: BTreeMap::new(),
                });
                record.connector = resource.name.clone();
                record.ownership = ownership.to_string();
                record.managed_owner = authority.and_then(|a| a.managed_owner.clone());
                record.available = false;
                record.failed_stage = None;
                record.material_drift = false;
                record.pin_expires_at_unix = None;
                record.key_expires_at_unix = None;
                record.expiry_warning = false;
                record.last_verification_unix = Some(unix_now());
                let secret_started = Instant::now();
                let deadline = tokio::time::Instant::now() + CONTINUITY_DEADLINE / 2;
                let secrets = match tokio::time::timeout_at(
                    deadline,
                    ResolvedConnectorSecrets::for_resource(&resource, resolver),
                )
                .await
                {
                    Ok(Ok(secrets)) => secrets,
                    _ => {
                        record_stage(&mut record, "secret_resolution", secret_started.elapsed());
                        record.failed_stage = Some("secret_resolution".into());
                        if let Ok(mut state) = health.lock() {
                            state.0.insert(resource.name.clone(), record);
                        }
                        return None;
                    }
                };
                record_stage(&mut record, "secret_resolution", secret_started.elapsed());
                let build_started = Instant::now();
                let built = tokio::time::timeout_at(deadline, async {
                    if let Some(expected) = authority.and_then(|a| a.material_digest) {
                        match build_measured(factory, &resource, secrets).await {
                            Ok((provider, digest)) if expected.as_slice() == digest.as_ref() => {
                                Ok(provider)
                            }
                            Ok(_) => {
                                record.failed_stage = Some("material_verification".into());
                                record.material_drift = true;
                                Err(Error::access_denied("connector material drifted"))
                            }
                            Err(error) => {
                                record.failed_stage = Some("provider_build".into());
                                Err(error)
                            }
                        }
                    } else {
                        match factory.build(&resource, secrets).await {
                            Ok(provider) => Ok(provider),
                            Err(error) => {
                                record.failed_stage = Some("provider_build".into());
                                Err(error)
                            }
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    record.failed_stage = Some("provider_build".into());
                    Err(Error::unavailable("provider build deadline"))
                });
                let build_elapsed = build_started.elapsed();
                record_stage(&mut record, "provider_build", build_elapsed);
                if authority.and_then(|a| a.material_digest).is_some() {
                    record_stage(&mut record, "material_verification", build_elapsed);
                }
                let provider = match built {
                    Ok(value) => value,
                    Err(_) => {
                        if let Ok(mut state) = health.lock() {
                            state.0.insert(resource.name.clone(), record);
                        }
                        return None;
                    }
                };
                if let Some(expiry) = provider.trust_expiry().await {
                    record.pin_expires_at_unix = expiry.not_after_unix;
                    record.key_expires_at_unix = expiry.signing_key_expires_at_unix;
                    record.expiry_warning = expiry
                        .not_after_unix
                        .into_iter()
                        .chain(expiry.signing_key_expires_at_unix)
                        .any(|deadline| deadline <= unix_now().saturating_add(86_400));
                }
                record.available = true;
                let verified_at = unix_now();
                record.last_success_unix = Some(verified_at);
                record.last_verification_unix = Some(verified_at);
                if let Ok(mut state) = health.lock() {
                    state.0.insert(resource.name.clone(), record);
                }
                Some((
                    resource.name.clone(),
                    ProviderEntry {
                        summary: resource.summary(),
                        provider,
                        check,
                    },
                ))
            });
        }
        let mut entries = BTreeMap::new();
        while let Some(outcome) = builds.next().await {
            if let Some((name, entry)) = outcome {
                entries.insert(name, entry);
            }
        }
        Ok(ProviderSnapshot { entries })
    }
    /// Return whether a connector name is reserved by static configuration,
    /// including disabled static resources.
    pub fn static_name_reserved(&self, name: &str) -> Result<bool> {
        let source = self.source.get()
            .ok_or_else(|| Error::unavailable("SSO provider authority is not started"))?;
        Ok(source.static_names.contains(name))
    }


    /// Start the sole granting lifecycle. The initial snapshot is fully decoded and constructed
    /// before readiness is acknowledged; the task owns only the shared snapshot, never `self`.
    pub async fn start_backend(
        &self,
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        static_resources: Vec<SsoConnectorResource>,
        existing_roles: BTreeSet<String>,
        resolver: Arc<dyn SecretResolver>,
        factory: Arc<dyn ProviderFactory>,
    ) -> Result<()> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is not bound to connector backend",
            ));
        }
        let static_names = static_resources.iter().map(|resource| resource.name.clone()).collect();
        self.source
            .set(AuthoritySource {
                backend: backend.clone(),
                audit: audit.clone(),
                roles: existing_roles.clone(),
                static_names,
                resolver: resolver.clone(),
                factory: factory.clone(),
            })
            .map_err(|_| Error::unavailable("provider registry is already started"))?;
        self.clear();
        let status = self.status.clone();
        let snapshot = self.snapshot.clone();
        let health = self.health.clone();
        let task = AuthorityTask::spawn(
            "SSO provider authority monitor",
            move |shutdown| async move {
                loop {
                    let result: Result<()> = async {
                        let (mut watch, reset) = AuthorityWatch::open(
                            backend.clone(),
                            SSO_CONNECTOR_PREFIX,
                            status.clone(),
                            Vec::new(),
                        )
                        .await?;
                        let store = ConnectorStore::new(backend.clone(), audit.clone())?;
                        let mut authorities = BTreeMap::new();
                        let result = tokio::time::timeout(CONTINUITY_DEADLINE, async {
                            for item in reset.items {
                                let authority = store.accepted(item, None, &existing_roles).await?;
                                authorities.insert(authority.resource.name.clone(), authority);
                            }
                            let value = Self::build_snapshot(
                                &static_resources,
                                &authorities,
                                &existing_roles,
                                resolver.as_ref(),
                                factory.as_ref(),
                                health.as_ref(),
                            )
                            .await?;
                            Ok(value)
                        })
                        .await;
                        match result {
                            Ok(Ok(value)) => {
                                snapshot.store(Arc::new(value));
                                watch.applied()?;
                            }
                            Ok(Err(error)) => return Err(error),
                            Err(_) => {
                                return Err(Error::unavailable(
                                    "SSO connector snapshot deadline exceeded",
                                ))
                            }
                        }
                        let mut verifier_refresh=tokio::time::interval_at(tokio::time::Instant::now()+std::time::Duration::from_secs(60),std::time::Duration::from_secs(60));
                        verifier_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        loop {
                            let event=tokio::select! { biased;
                                _=shutdown.cancelled()=>return Ok(()),
                                result=watch.next()=>Some(result?.event),
                                _=verifier_refresh.tick()=>None,
                            };
                            let had_event=event.is_some();
                            let result = tokio::time::timeout(CONTINUITY_DEADLINE, async {
                                match event {
                                    None=>{},
                                    Some(Event::Put(item)) => {
                                        let authority =
                                            store.accepted(item, None, &existing_roles).await?;
                                        authorities
                                            .insert(authority.resource.name.clone(), authority);
                                    }
                                    Some(Event::Delete { key }) => {
                                        let name = key
                                            .strip_prefix(SSO_CONNECTOR_PREFIX)
                                            .ok_or_else(|| {
                                                Error::bad_parameter("invalid connector change key")
                                            })?;
                                        authorities.remove(name);
                                    }
                                }
                                let value = Self::build_snapshot(
                                    &static_resources,
                                    &authorities,
                                    &existing_roles,
                                    resolver.as_ref(),
                                    factory.as_ref(),
                                    health.as_ref(),
                                )
                                .await?;
                                Ok(value)
                            })
                            .await;
                            match result {
                                Ok(Ok(value)) => {
                                    snapshot.store(Arc::new(value));
                                    if had_event {
                                        watch.applied()?;
                                    }
                                }
                                Ok(Err(error)) => return Err(error),
                                Err(_) => {
                                    return Err(Error::unavailable(
                                        "SSO connector refresh deadline exceeded",
                                    ))
                                }
                            }
                        }
                    }
                    .await;
                    snapshot.store(Arc::new(ProviderSnapshot::default()));
                    match result {
                        Ok(()) => return Ok(()),
                        Err(Error::Unavailable(_)) | Err(Error::HistoryUnavailable(_)) => {
                            tokio::select! {
                                biased;
                                _ = shutdown.cancelled() => return Ok(()),
                                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                            }
                        }
                        Err(error) => return Err(error),
                    }
                }
            },
        );
        if let Err(task) = self.monitor.set(task) {
            task.cancel();
            task.supervise(CancellationToken::new()).await?;
            return Err(Error::internal("provider monitor is already owned"));
        }
        self.monitor
            .get()
            .ok_or_else(|| Error::internal("provider monitor was not installed"))?
            .wait_ready(&self.status)
            .await
    }

    /// Supervise the owned provider authority monitor until shutdown or terminal failure.
    pub async fn supervise(&self, shutdown: CancellationToken) -> Result<()> {
        self.monitor
            .get()
            .ok_or_else(|| Error::unavailable("SSO provider authority is not started"))?
            .supervise(shutdown)
            .await
    }
}

pub async fn load_backend_resources(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    existing_roles: &BTreeSet<String>,
) -> Result<Vec<ConnectorAuthority>> {
    ConnectorStore::new(backend.clone(), audit.clone())?
        .list(existing_roles)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn connector_store_rejects_raw_rows() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let roles = BTreeSet::new();
        backend
            .put(Item::new(
                format!("{SSO_CONNECTOR_PREFIX}raw"),
                b"{}".to_vec(),
            ))
            .await?;
        let store = ConnectorStore::new(backend, audit)?;
        assert!(store.get("raw", &roles).await.is_err());
        Ok(())
    }
    struct TestProvider;
    #[async_trait]
    impl SsoProvider for TestProvider {
        async fn candidate_trust_digest(&self) -> Result<ring::digest::Digest> {
            Ok(ring::digest::digest(&ring::digest::SHA256,b"fixture-upstream-key"))
        }
        async fn begin(&self, _request: BeginLogin) -> std::result::Result<LoginStart, ProviderError> { Err(ProviderError { category: ProviderErrorCategory::Protocol, message: "test".into() }) }
        async fn complete(&self, _callback: CallbackInput) -> std::result::Result<Authentication, ProviderError> { Err(ProviderError { category: ProviderErrorCategory::Protocol, message: "test".into() }) }
        async fn diagnose(&self) -> DiagnosticReport { DiagnosticReport { connector: "test".into(), passed: true, category: None } }
    }
    struct TestFactory { failing: std::sync::atomic::AtomicBool }
    #[async_trait]
    impl ProviderFactory for TestFactory {
        async fn build(&self, resource: &SsoConnectorResource, _secrets: ResolvedConnectorSecrets) -> Result<Arc<dyn SsoProvider>> {
            if self.failing.load(std::sync::atomic::Ordering::Acquire) && resource.name == "broken" { return Err(Error::unavailable("issuer unavailable")); }
            Ok(Arc::new(TestProvider))
        }
    }
    fn test_resource(name: &str) -> Result<SsoConnectorResource> {
        serde_json::from_value(serde_json::json!({"schema_version":1,"name":name,"revision":1,"enabled":true,"kind":"oidc","issuer":"https://issuer.example","client_id":"client","client_secret":"secret","redirect_uri":"https://pathwarden.example/callback","test_mode":true,"mappings":[{"claim":"department","value":"engineering","roles":["viewer"]}]}))
            .map_err(|_| Error::bad_parameter("test resource must decode"))
    }
    #[tokio::test]
    async fn material_rotation_withdraws_a_published_verifier_on_refresh_and_cold_load() -> TestResult {
        let first=ProviderRegistry::new(); let cold=ProviderRegistry::new();
        let factory=TestFactory {failing: false.into()};
        let current=SecretMapResolver::new([("secret".into(),"current".into())])?;
        let next=SecretMapResolver::new([("secret".into(),"next".into())])?;
        let resource=test_resource("measured")?; let static_resources=[test_resource("healthy")?];
        let roles=BTreeSet::from(["viewer".into()]);
        let secret=ResolvedConnectorSecrets::for_resource(&resource,&current).await?;
        let (_,digest)=build_measured(&factory,&resource,secret).await?;
        let backend=BTreeMap::from([("measured".into(), ConnectorAuthority {resource,check:Condition::Absent{key:"fixture".into()},managed_owner:None,material_digest:Some(digest.as_ref().try_into()?)})]);
        let warm=ProviderRegistry::build_snapshot(&static_resources,&backend,&roles,&current,&factory,&first.health).await?;
        assert_eq!(warm.revision("measured"),Some(1)); first.snapshot.store(Arc::new(warm));
        let (a,b)=tokio::try_join!(ProviderRegistry::build_snapshot(&static_resources,&backend,&roles,&next,&factory,&first.health),ProviderRegistry::build_snapshot(&static_resources,&backend,&roles,&next,&factory,&cold.health))?;
        for (snapshot,registry) in [(a,first),(b,cold)] {
            assert_eq!(snapshot.revision("healthy"),Some(1)); assert_eq!(snapshot.revision("measured"),None);
            let report=registry.health();let measured=report.connectors.iter().find(|r|r.connector=="measured").ok_or("no health entry")?;
            assert!(measured.material_drift && !measured.available);assert_eq!(measured.failed_stage.as_deref(),Some("material_verification"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn two_registry_instances_isolate_failure_and_recover() -> TestResult {
        let first = ProviderRegistry::new();
        let second = ProviderRegistry::new();
        let factory = TestFactory { failing: std::sync::atomic::AtomicBool::new(true) };
        let resolver = SecretMapResolver::new([("secret".into(), "value".into())])?;
        let resources = vec![test_resource("healthy")?, test_resource("broken")?];
        let roles = BTreeSet::from(["viewer".into()]);
        let empty = BTreeMap::new();
        let first_snapshot = ProviderRegistry::build_snapshot(&resources, &empty, &roles, &resolver, &factory, &first.health).await?;
        let second_snapshot = ProviderRegistry::build_snapshot(&resources, &empty, &roles, &resolver, &factory, &second.health).await?;
        first.snapshot.store(Arc::new(first_snapshot));
        second.snapshot.store(Arc::new(second_snapshot));
        assert_eq!(first.snapshot().len(),1);
        assert_eq!(second.snapshot().len(),1);
        assert_eq!(first.health().connectors.iter().filter(|c| c.available).count(), 1);
        assert_eq!(second.health().connectors.iter().filter(|c| c.failed_stage.as_deref() == Some("provider_build")).count(), 1);
        factory.failing.store(false, std::sync::atomic::Ordering::Release);
        let repaired = ProviderRegistry::build_snapshot(&resources, &empty, &roles, &resolver, &factory, &first.health).await?;
        assert_eq!(repaired.len(), 2);
        assert_eq!(first.health().connectors.iter().filter(|c| c.available).count(), 2);
        assert_eq!(second.snapshot().len(), 1);
        Ok(())
    }
}
