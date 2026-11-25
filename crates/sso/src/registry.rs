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
use std::sync::Arc;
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

    async fn accepted(
        &self,
        item: Item,
        expected_name: Option<&str>,
        roles: &BTreeSet<String>,
    ) -> Result<ConnectorAuthority> {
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
        stored.resource.validate(roles)?;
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
        match self
            .backend
            .get(&format!("{SSO_CONNECTOR_PREFIX}{name}"))
            .await
        {
            Ok(item) => Ok(Some(self.accepted(item, Some(name), roles).await?)),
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
            result.push(self.accepted(item, None, roles).await?);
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
    pub return_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginStart {
    pub redirect: Url,
    pub state_cookie: Option<String>,
    pub saml_request: Option<SamlRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackInput {
    pub state: String,
    pub code: Option<String>,
    pub error: Option<String>,
    pub expected_nonce: Option<String>,
    pub pkce_verifier: Option<String>,
    pub saml_request: Option<SamlRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthContext {
    pub methods: Vec<String>,
    pub provider_context: Option<String>,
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
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProviderErrorCategory {
    Configuration,
    State,
    UpstreamDenied,
    UpstreamUnavailable,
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

#[async_trait]
pub trait SsoProvider: Send + Sync {
    async fn begin(&self, request: BeginLogin) -> std::result::Result<LoginStart, ProviderError>;
    async fn complete(
        &self,
        callback: CallbackInput,
    ) -> std::result::Result<Authentication, ProviderError>;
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
    /// Identity of the effective upstream trust used by a managed candidate,
    /// independent of configured secret references and the local role policy.
    async fn candidate_trust_digest(&self) -> Result<ring::digest::Digest> {
        Err(Error::bad_parameter("provider does not support managed candidate tests"))
    }
    fn logout_redirect(&self) -> Option<Url> {
        None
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
            SsoConnectorSpec::Oidc(spec) => vec![("client_secret", &spec.client_secret)],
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
                if let Some(reference) = &spec.decryption_key {
                    refs.push(("decryption_key", reference));
                }
                refs
            }
        };
        let mut values = BTreeMap::new();
        for (field, reference) in references {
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

pub struct ProviderRegistry {
    snapshot: Arc<ArcSwap<ProviderSnapshot>>,
    status: AuthorityStatus,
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
            source: std::sync::OnceLock::new(),
            monitor: std::sync::OnceLock::new(),
        }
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
        resources.extend(backend_resources.values().map(|a| a.resource.clone()));
        crate::resource::validate_resources(&resources, existing_roles)?;
        let mut entries = BTreeMap::new();
        for resource in resources.into_iter().filter(|r| r.enabled) {
            let authority = backend_resources.get(&resource.name);
            let check = authority.map(|a| a.check.clone());
            let managed = authority.and_then(|a| a.managed_owner.as_ref()).is_some();
            let built = async {
                let secrets = ResolvedConnectorSecrets::for_resource(&resource, resolver).await?;
                if !managed {
                    return factory.build(&resource, secrets).await;
                }
                let expected = authority.and_then(|a| a.material_digest)
                    .ok_or_else(|| Error::access_denied("managed connector material is not pinned"))?;
                let (provider, digest) = build_measured(factory, &resource, secrets).await?;
                if expected.as_slice() != digest.as_ref() {
                    return Err(Error::access_denied("managed connector material drifted"));
                }
                Ok(provider)
            }.await;
            let provider = match built {
                Ok(value) => value,
                Err(_error) if managed => continue,
                Err(error) => return Err(error),
            };
            entries.insert(
                resource.name.clone(),
                ProviderEntry {
                    summary: resource.summary(),
                    provider,
                    check,
                },
            );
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
                            Self::build_snapshot(
                                &static_resources,
                                &authorities,
                                &existing_roles,
                                resolver.as_ref(),
                                factory.as_ref(),
                            )
                            .await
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
                        loop {
                            let event = tokio::select! {
                                biased;
                                _ = shutdown.cancelled() => return Ok(()),
                                result = watch.next() => result?.event,
                            };
                            let result = tokio::time::timeout(CONTINUITY_DEADLINE, async {
                                match event {
                                    Event::Put(item) => {
                                        let authority =
                                            store.accepted(item, None, &existing_roles).await?;
                                        authorities
                                            .insert(authority.resource.name.clone(), authority);
                                    }
                                    Event::Delete { key } => {
                                        let name = key
                                            .strip_prefix(SSO_CONNECTOR_PREFIX)
                                            .ok_or_else(|| {
                                                Error::bad_parameter("invalid connector change key")
                                            })?;
                                        authorities.remove(name);
                                    }
                                }
                                Self::build_snapshot(
                                    &static_resources,
                                    &authorities,
                                    &existing_roles,
                                    resolver.as_ref(),
                                    factory.as_ref(),
                                )
                                .await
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
}
