//! Drafts are immutable revisions, outside the live SSO registry. Saving a draft
//! cannot select it, authenticate a user, or replace a working connector.
use super::*;
use pw_rbac::RoleStore;
use pw_sso::resource::{SsoConnectorResource, SsoConnectorSpec};

#[derive(Serialize, Deserialize)]
struct Draft {
    cluster: String,
    tenant: String,
    #[serde(default)]
    generation: u64,
    resource: SsoConnectorResource,
    release: ReleaseRef,
}

fn draft_key(cluster: &str, tenant: &str, id: &str, revision: u64) -> String {
    format!(
        "/okta/drafts/{}/{}/{}/{revision}",
        part(cluster),
        part(tenant),
        part(id)
    )
}
#[derive(Serialize, Deserialize)]
struct ActivationMarker {
    cluster: String,
    tenant: String,
    integration_id: String,
    #[serde(default)]
    generation: u64,
    candidate_revision: u64,
    role_policy_digest: [u8; 32],
    material_digest: [u8; 32],
    release: ReleaseRef,
}

fn activation_marker_key(cluster: &str, tenant: &str, id: &str, revision: u64) -> String {
    format!("/okta/activation/{}/{}/{}/{revision}", part(cluster), part(tenant), part(id))
}

fn mapping_roles(
    resource: &SsoConnectorResource,
    integration: &Integration,
) -> Result<Vec<String>> {
    if resource.name != integration.integration_id {
        return Err(Error::bad_parameter(
            "draft connector must match enrollment",
        ));
    }
    let mappings = match &resource.spec {
        SsoConnectorSpec::OktaOidc(spec)
            if !spec.oidc.test_mode && spec.oidc.endpoints.is_none() =>
        {
            spec.oidc.client_secret.validate_env()?;
            &spec.oidc.mappings
        }
        SsoConnectorSpec::Saml(spec) if !spec.test_mode => {
            for reference in spec.signing_certificates.iter()
                .chain(&spec.signing_key)
                .chain(&spec.signing_certificate)
                .chain(&spec.decryption_key)
            {
                reference.validate_env()?;
            }
            &spec.mappings
        }
        _ => return Err(Error::bad_parameter(
            "enrollment requires Okta OIDC discovery or SAML with production transport validation",
        )),
    };
    let mut names: Vec<_> = mappings
        .iter()
        .flat_map(|mapping| mapping.roles.iter().cloned())
        .collect();
    names.sort_unstable();
    names.dedup();
    Ok(names)
}
fn validate_provider_binding(
    resource: &SsoConnectorResource,
    integration: &Integration,
) -> Result<()> {
    let origin = reqwest::Url::parse(&integration.org_origin)
        .map_err(|_| Error::bad_parameter("invalid enrolled org origin"))?;
    match &resource.spec {
        SsoConnectorSpec::OktaOidc(spec) => {
            let issuer = reqwest::Url::parse(&spec.oidc.issuer)
                .map_err(|_| Error::bad_parameter("invalid OIDC issuer"))?;
            if issuer.scheme() != "https"
                || !issuer.username().is_empty()
                || issuer.password().is_some()
                || issuer.query().is_some()
                || issuer.fragment().is_some()
                || issuer.origin().ascii_serialization() != origin.origin().ascii_serialization()
            {
                return Err(Error::bad_parameter(
                    "OIDC issuer must be on the enrolled org without credentials or query",
                ));
            }
            let path = issuer.path();
            let valid_org = path.is_empty() || path == "/";
            let valid_custom = path
                .strip_prefix("/oauth2/")
                .filter(|server| {
                    !server.is_empty()
                        && !server.contains('/')
                        && !server.contains('%')
                        && server.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
                        })
                })
                .is_some();
            if !valid_org && !valid_custom {
                return Err(Error::bad_parameter(
                    "OIDC issuer must be the enrolled org or a custom auth-server path",
                ));
            }
        }
        SsoConnectorSpec::Saml(spec) => {
            if spec.directory.is_some() {
                return Err(Error::bad_parameter("managed Okta SAML cannot select a directory reader"));
            }
            if spec.metadata_xml.is_some() {
                return Err(Error::bad_parameter(
                    "managed Okta enrollment requires metadata fetched from the enrolled org",
                ));
            }
            let metadata = reqwest::Url::parse(&spec.metadata_url)
                .map_err(|_| Error::bad_parameter("invalid SAML metadata URL"))?;
            if metadata.scheme() != "https"
                || !metadata.username().is_empty()
                || metadata.password().is_some()
                || metadata.query().is_some()
                || metadata.fragment().is_some()
                || metadata.origin().ascii_serialization() != origin.origin().ascii_serialization()
                || metadata.path() == "/"
                || metadata.path().contains('%')
                || metadata.path().contains("//")
            {
                return Err(Error::bad_parameter(
                    "SAML metadata must be a path on the enrolled org without credentials or query",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

// A draft author may name a reference, but only the deployment owner may
// delegate process credentials to an enrolled application and protocol field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateSecretGrant {
    cluster: String,
    tenant: String,
    integration: String,
    org_origin: String,
    workforce_app_id: String,
    issuer: String,
    relying_party: String,
    /// Legacy grants authorize the relying party as both the audience and SP entity ID.
    #[serde(default)]
    service_provider_issuer: Option<String>,
    callback: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    metadata_pins: Vec<String>,
    #[serde(default)]
    signing_key: Option<String>,
    #[serde(default)]
    signing_certificate: Option<String>,
    #[serde(default)]
    signing_key_next: Option<String>,
    #[serde(default)]
    signing_certificate_next: Option<String>,
    #[serde(default)]
    decryption_key: Option<String>,
}

impl CandidateSecretGrant {
    fn allows(&self, integration: &Integration, spec: &SsoConnectorSpec) -> bool {
        if self.cluster != integration.cluster || self.tenant != integration.tenant
            || self.integration != integration.integration_id
            || self.org_origin != integration.org_origin
            || self.workforce_app_id != integration.workforce_app_id
        {
            return false;
        }
        let allowed = |used: &Option<pw_sso::resource::SecretRef>, granted: &Option<String>| {
            used.as_ref().is_none_or(|r| Some(r.expose_ref()) == granted.as_deref())
        };
        match spec {
            SsoConnectorSpec::OktaOidc(spec) => self.issuer == spec.oidc.issuer
                && self.relying_party == spec.oidc.client_id && self.callback == spec.oidc.redirect_uri
                && self.client_secret.as_deref() == Some(spec.oidc.client_secret.expose_ref()),
            SsoConnectorSpec::Saml(spec) => self.issuer == spec.issuer
                && spec.directory.is_none()
                && self.relying_party == spec.audience && self.callback == spec.assertion_consumer_url
                && self.service_provider_issuer.as_deref().unwrap_or(&self.relying_party) == spec.sp_entity_id()
                && spec.signing_certificates.iter().all(|r| self.metadata_pins.iter().any(|p| p == r.expose_ref()))
                && allowed(&spec.signing_key, &self.signing_key)
                && allowed(&spec.signing_certificate, &self.signing_certificate)
                && allowed(&spec.signing_key_next, &self.signing_key_next)
                && allowed(&spec.signing_certificate_next, &self.signing_certificate_next)
                && allowed(&spec.decryption_key, &self.decryption_key),
            _ => false,
        }
    }
}

fn authorize_candidate_secrets(integration: &Integration, spec: &SsoConnectorSpec) -> Result<()> {
    static GRANTS: std::sync::OnceLock<Vec<CandidateSecretGrant>> = std::sync::OnceLock::new();
    let grants = GRANTS.get_or_init(|| {
        std::env::var("PATHWARD_OKTA_CANDIDATE_SECRET_POLICY").ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default()
    });
    if grants.iter().any(|grant| grant.allows(integration, spec)) {
        Ok(())
    } else {
        Err(Error::access_denied("candidate credentials are not delegated to this application"))
    }
}

/// The verifier-facing, immutable candidate snapshot. The resource contains
/// secret *references*, never secret values, and is intentionally not
/// serializable as an operator projection.
struct CandidateAuthority {
    resource: SsoConnectorResource,
    role_policy: [u8; 32],
    admission: pw_backend::authority::AdmissionChecks,
}

/// Browser handoff only. Protocol secrets and revision predicates stay server-side.
pub struct TestInitiation {
    pub state: String,
    pub redirect: reqwest::Url,
}


pub struct CandidateTarget<'a> {
    pub target: RevisionTarget<'a>,
    pub candidate_revision: u64,
}

pub struct TestCallback<'a> {
    pub target: RevisionTarget<'a>,
    pub candidate_revision: u64,
    pub browser_binding: &'a str,
    pub state: &'a str,
    pub callback: pw_sso::registry::CallbackInput,
}

struct TestBinding<'a> {
    cluster: &'a str,
    tenant: &'a str,
    integration: &'a str,
    integration_revision: u64,
    candidate_revision: u64,
    tester: &'a str,
    browser: &'a str,
    role_policy: &'a [u8; 32],
}
fn test_binding(input: TestBinding<'_>) -> String {
    let TestBinding {
        cluster,
        tenant,
        integration,
        integration_revision,
        candidate_revision,
        tester,
        browser,
        role_policy,
    } = input;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"pathwarden/okta/candidate-test/v2");
    digest.update(role_policy);
    digest.update(&integration_revision.to_be_bytes());
    digest.update(&candidate_revision.to_be_bytes());
    for field in [cluster, tenant, integration, tester, browser] {
        digest.update(&(field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    hex::encode(digest.finish())
}

/// Read the currently selected immutable candidate under the operator's test
/// authority.  This is the sole candidate read used by the verifier; callers
/// must supply the integration revision they observed when starting the test.
async fn get_candidate(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    authority: &OktaAuthority,
    target: RevisionTarget<'_>,
    candidate_revision: u64,
    allow_prior: bool,
    privilege: Privilege,
) -> Result<CandidateAuthority> {
    let RevisionTarget {
        cluster,
        tenant,
        integration_id,
        expected_revision,
    } = target;
    let mut admission = authority
        .authorize(backend, privilege, cluster, tenant, integration_id)
        .await?;
    let item = backend.get(&key(cluster, tenant, integration_id)).await?;
    let integration_item_revision = item.revision.clone();
    let integration = accepted(
        backend,
        audit,
        item,
        cluster,
        tenant,
        integration_id,
    )
    .await?;
    if !integration.accepts_candidate() {
        return Err(Error::access_denied("integration is not active"));
    }
    if integration.revision != expected_revision
        || (!allow_prior && integration.candidate_revision != Some(candidate_revision))
        || (allow_prior && integration.candidate_revision.is_none_or(|selected| candidate_revision > selected))
    {
        return Err(Error::already_exists(
            "enrollment or candidate revision changed",
        ));
    }
    let draft_item = backend
        .get(&draft_key(
            cluster,
            tenant,
            integration_id,
            candidate_revision,
        ))
        .await
        .map_err(|_| Error::access_denied("candidate is unavailable"))?;
    let draft: Draft = serde_json::from_slice(&draft_item.value)
        .map_err(|_| Error::access_denied("candidate is not an accepted envelope"))?;
    if draft.cluster != cluster
        || draft.tenant != tenant
        || draft.generation != integration.generation
        || draft.resource.name != integration_id
        || draft.resource.revision != candidate_revision
    {
        return Err(Error::access_denied("candidate identity mismatch"));
    }
    let receipt = audit.check_release(&draft.release).await?;
    if receipt.committed_revision != draft_item.revision {
        return Err(Error::access_denied("candidate publication revision mismatch"));
    }
    validate_provider_binding(&draft.resource, &integration)?;
    authorize_candidate_secrets(&integration, &draft.resource.spec)?;
    let destinations = authority
        .roles
        .authority(&mapping_roles(&draft.resource, &integration)?)
        .await?;
    let role_policy = destinations.policy_digest()?;
    draft
        .resource
        .validate(&destinations.roles.into_keys().collect())?;
    admission.extend(destinations.checks);
    let integration_check = Condition::Revision {
        key: key(cluster, tenant, integration_id),
        revision: integration_item_revision,
    };
    let candidate_check = Condition::Revision {
        key: draft_item.key,
        revision: draft_item.revision,
    };
    admission.add_conditions(vec![integration_check, candidate_check]);
    Ok(CandidateAuthority {
        resource: draft.resource,
        role_policy,
        admission,
    })
}

/// Start a browser test using the existing single-use login transaction.  A
/// test has no login token or redirect target, and its binding is scoped to
/// the authenticated operator as well as the caller's browser binding.
pub async fn begin_verified_test(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    authority: &OktaAuthority,
    providers: &pw_sso::registry::ProviderRegistry,
    transactions: &pw_sso::transaction::LoginTransactionStore,
    candidate: CandidateTarget<'_>,
    browser_binding: &str,
) -> Result<TestInitiation> {
    let CandidateTarget { target, candidate_revision } = candidate;
    if browser_binding.is_empty() {
        return Err(Error::bad_parameter("test browser binding is empty"));
    }
    if !transactions.bound_to(backend) {
        return Err(Error::access_denied("transaction authority mismatch"));
    }
    let RevisionTarget {
        cluster,
        tenant,
        integration_id,
        expected_revision,
    } = target;
    let candidate = get_candidate(
        backend,
        audit,
        authority,
        RevisionTarget {
            cluster,
            tenant,
            integration_id,
            expected_revision,
        },
        candidate_revision,
        false,
        Privilege::Test,
    )
    .await?;
    let protocol = match &candidate.resource.spec {
        SsoConnectorSpec::OktaOidc(_) => pw_sso::transaction::LoginProtocol::Oidc,
        SsoConnectorSpec::Saml(_) => pw_sso::transaction::LoginProtocol::Saml,
        _ => return Err(Error::bad_parameter("candidate protocol is not supported")),
    };
    let tester = authority.actor().to_owned();
    let source_binding = test_binding(TestBinding {
        cluster,
        tenant,
        integration: integration_id,
        integration_revision: expected_revision,
        candidate_revision,
        tester: &tester,
        browser: browser_binding,
        role_policy: &candidate.role_policy,
    });
    let provider_authority = providers
        .candidate_provider_authority(backend, &candidate.resource, candidate.admission)
        .await?;
    let transaction = transactions
        .create(pw_sso::transaction::NewLoginTransaction {
            purpose: pw_sso::transaction::TransactionPurpose::CandidateTest,
            connector: integration_id.to_owned(),
            revision: candidate_revision,
            protocol,
            redirect_target: None,
            login_token_id: None,
            tester: Some(tester),
            requested_auth_context: Default::default(),
            source_binding: provider_authority.binding(&source_binding),
        })
        .await?;
    let login = provider_authority
        .begin(pw_sso::registry::BeginLogin {
            state: transaction.state.clone(),
            nonce: transaction.nonce,
            pkce_verifier: transaction.pkce_verifier,
            return_to: None,
        })
        .await?;
    if let Some(saml_request) = login.saml_request {
        transactions
            .attach_saml_request(&transaction.state, saml_request)
            .await?;
    }
    let redirect = login.redirect;
    Ok(TestInitiation {
        state: transaction.state,
        redirect,
    })
}

/// Verify a provider callback for the exact candidate transaction and consume
/// it atomically. The provider authentication is intentionally not returned;
/// only non-credential evidence is durable.
pub async fn consume_verified_test(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    authority: &OktaAuthority,
    providers: &pw_sso::registry::ProviderRegistry,
    transactions: &pw_sso::transaction::LoginTransactionStore,
    request: TestCallback<'_>,
) -> Result<pw_sso::transaction::CandidateDiagnostic> {
    let TestCallback { target, candidate_revision, browser_binding, state, callback } = request;
    if !transactions.bound_to(backend) {
        return Err(Error::access_denied("candidate transaction backend mismatch"));
    }
    let RevisionTarget {
        cluster,
        tenant,
        integration_id,
        expected_revision,
    } = target;
    let candidate = get_candidate(
        backend,
        audit,
        authority,
        RevisionTarget {
            cluster,
            tenant,
            integration_id,
            expected_revision,
        },
        candidate_revision,
        false,
        Privilege::Test,
    )
    .await?;
    let tester = authority.actor();
    let binding = test_binding(TestBinding {
        cluster,
        tenant,
        integration: integration_id,
        integration_revision: expected_revision,
        candidate_revision,
        tester,
        browser: browser_binding,
        role_policy: &candidate.role_policy,
    });
    let provider_authority = providers
        .candidate_provider_authority(backend, &candidate.resource, candidate.admission)
        .await?;
    transactions
        .consume_candidate_test_verified(
            pw_sso::transaction::CandidateTestBinding {
                raw_state: state,
                connector: integration_id,
                revision: candidate_revision,
                tester,
                expected_source_binding: &binding,
            },
            callback,
            provider_authority,
            pw_sso::transaction::TestProofContext {
                audit, cluster, tenant, enrollment_revision: expected_revision,
                role_policy_digest: candidate.role_policy,
            },
        )
        .await
}

/// Save a candidate and advance its pointer in the same accepted operation.
/// Mapping destinations are checked against the bound role catalog, independently
/// from the actor's roles. Publication must recheck current role and trust policy.
pub async fn save(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    authority: &OktaAuthority,
    target: RevisionTarget<'_>,
    mut resource: SsoConnectorResource,
    operation_id: &str,
) -> Result<Projection> {
    let RevisionTarget {
        cluster,
        tenant,
        integration_id,
        expected_revision,
    } = target;
    let mut permission = authority
        .authorize(backend, Privilege::Test, cluster, tenant, integration_id)
        .await?;
    let k = key(cluster, tenant, integration_id);
    let item = backend.get(&k).await?;
    let previous = item.revision.clone();
    let mut integration = accepted(backend, audit, item, cluster, tenant, integration_id).await?;
    if !integration.accepts_candidate() {
        return Err(Error::access_denied("integration is not active"));
    }
    if integration.revision != expected_revision
        || resource.revision != integration.candidate_revision.unwrap_or(0)
    {
        return Err(Error::already_exists(
            "enrollment or draft revision changed",
        ));
    }
    validate_provider_binding(&resource, &integration)?;
    let destinations = authority
        .roles
        .authority(&mapping_roles(&resource, &integration)?)
        .await?;
    resource.validate(&destinations.roles.into_keys().collect())?;
    permission.extend(destinations.checks);
    let next = expected_revision
        .checked_add(1)
        .ok_or_else(|| Error::bad_parameter("integration revision exhausted"))?;
    integration.revision = next;
    integration.candidate_revision = Some(next);
    resource.revision = next;
    let dk = draft_key(cluster, tenant, integration_id, next);
    let event = AuditEvent::new("okta.integration.draft_saved")
        .with("actor", authority.actor())
        .with("cluster", cluster)
        .with("tenant", tenant)
        .with("integration", integration_id)
        .with("revision", next.to_string())
        .for_operation(operation_id, "commit");
    let release = event.release_ref();
    let generation = integration.generation;
    let projection = integration.projection();
    let stored = serde_json::to_vec(&Stored {
        integration,
        release: release.clone(),
    })
    .map_err(|_| Error::internal("serialize integration"))?;
    let draft = serde_json::to_vec(&Draft {
        cluster: cluster.into(),
        tenant: tenant.into(),
        generation,
        resource,
        release,
    })
    .map_err(|_| Error::internal("serialize candidate"))?;
    permission
        .commit(|mut checks| async move {
            checks.push(Condition::Revision {
                key: k.clone(),
                revision: previous,
            });
            checks.push(Condition::Absent { key: dk.clone() });
            audit
                .commit(
                    AuditIntent::new(event, checks.clone(), None),
                    Batch {
                        operation_id: format!("{operation_id}:draft"),
                        checks,
                        writes: vec![
                            Mutation::Put(Item::new(k, stored)),
                            Mutation::Put(Item::new(dk, draft)),
                        ],
                    },
                )
                .await?;
            Ok(projection)
        })
        .await
}
pub(crate) struct VerifiedStepUp {
    pub(crate) expires_at_unix: u64,
    pub(crate) checks: pw_backend::authority::AdmissionChecks,
    pub(crate) witness: Condition,
}

struct ActivationMode<'a> {
    rollback: bool,
    operation_id: &'a str,
    step_up: Option<VerifiedStepUp>,
}

pub(crate) async fn activate_with_step_up(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, authority: &OktaAuthority,
    providers: &pw_sso::registry::ProviderRegistry, candidate: CandidateTarget<'_>,
    proof: VerifiedStepUp, operation_id: &str,
) -> Result<Projection> {
    let CandidateTarget { target, candidate_revision } = candidate;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::internal("clock before epoch"))?.as_secs();
    if now >= proof.expires_at_unix {
        return Err(Error::access_denied("step-up proof expired"));
    }
    activate_inner(backend, audit, authority, providers, target, candidate_revision,
        ActivationMode { rollback: false, operation_id, step_up: Some(proof) }).await
}

pub async fn activate(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, authority: &OktaAuthority,
    providers: &pw_sso::registry::ProviderRegistry, candidate: CandidateTarget<'_>,
    rollback: bool, operation_id: &str,
) -> Result<Projection> {
    let CandidateTarget { target, candidate_revision } = candidate;
    activate_inner(backend, audit, authority, providers, target, candidate_revision,
        ActivationMode { rollback, operation_id, step_up: None }).await
}

/// Atomically activate a tested candidate in the managed SSO registry.
async fn activate_inner(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, authority: &OktaAuthority,
    providers: &pw_sso::registry::ProviderRegistry, target: RevisionTarget<'_>,
    candidate_revision: u64, mode: ActivationMode<'_>,
) -> Result<Projection> {
    let ActivationMode { rollback, operation_id, step_up } = mode;
    let RevisionTarget { cluster, tenant, integration_id, expected_revision } = target;
    // get_candidate authorizes this exact publish target before reading its draft.
    let candidate = get_candidate(backend, audit, authority,
        RevisionTarget { cluster, tenant, integration_id, expected_revision }, candidate_revision, rollback, Privilege::Publish).await?;
    if providers.static_name_reserved(integration_id)? {
        return Err(Error::already_exists("connector name is configuration owned"));
    }
    let integration_key = key(cluster, tenant, integration_id);
    let item = backend.get(&integration_key).await?;
    let item_revision = item.revision.clone();
    let mut integration = accepted(backend, audit, item, cluster, tenant, integration_id).await?;
    if integration.source != IntegrationSource::Managed {
        return Err(Error::access_denied("static integrations are configuration owned"));
    }
    if integration.revision != expected_revision {
        return Err(Error::already_exists("integration revision changed"));
    }
    if !rollback && integration.publish_step_up_connector.is_some() && step_up.is_none() {
        return Err(Error::access_denied("publishing this integration requires approved web-console step-up authentication"));
    }
    let selected = integration.candidate_revision.ok_or_else(|| Error::access_denied("integration has no candidate"))?;
    if (!rollback && candidate_revision != selected) || candidate_revision > selected || candidate_revision == 0 {
        return Err(Error::bad_parameter("candidate revision is not selected"));
    }
    let marker_key = activation_marker_key(cluster, tenant, integration_id, candidate_revision);
    let marker = match (rollback, backend.get(&marker_key).await) {
        (true, Ok(item)) => {
            let marker: ActivationMarker = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("activation marker is invalid"))?;
            if marker.cluster != cluster || marker.tenant != tenant
                || marker.integration_id != integration_id
                || marker.generation != integration.generation
                || marker.candidate_revision != candidate_revision {
                return Err(Error::access_denied("activation marker identity mismatch"));
            }
            let receipt = audit.check_release(&marker.release).await?;
            if receipt.committed_revision != item.revision {
                return Err(Error::access_denied("activation marker publication mismatch"));
            }
            Some((marker, Condition::Revision { key: item.key, revision: item.revision }))
        }
        (true, Err(Error::NotFound(_))) => return Err(Error::access_denied("candidate has no retained activation marker")),
        (true, Err(error)) => return Err(error),
        (false, Ok(_)) => return Err(Error::already_exists("candidate was already activated")),
        (false, Err(Error::NotFound(_))) => None,
        (false, Err(error)) => return Err(error),
    };
    let (tested_policy, tested_material, evidence_check) = match marker {
        Some((marker, check)) => (marker.role_policy_digest, marker.material_digest, check),
        None => {
            let (proof, check) = pw_sso::transaction::load_candidate_test_proof(
                backend, audit, cluster, tenant, integration_id, candidate_revision,
            ).await?;
            if proof.enrollment_revision != expected_revision {
                return Err(Error::access_denied("candidate enrollment changed since test"));
            }
            (proof.role_policy_digest, proof.material_digest, check)
        }
    };
    if tested_policy != candidate.role_policy {
        return Err(Error::access_denied("candidate role policy changed"));
    }
    let verifier = providers.candidate_provider_authority(backend, &candidate.resource, candidate.admission).await?;
    let material_digest = verifier.material_digest();
    if material_digest != tested_material {
        return Err(Error::access_denied("candidate trust or secret material changed"));
    }
    let mut admission = verifier.into_checks();
    let connector_key = format!("{}{}", pw_sso::registry::SSO_CONNECTOR_PREFIX, integration_id);
    let connector_check = match backend.get(&connector_key).await {
        Ok(existing) => {
            let roles = authority.roles.list().await?.into_iter().map(|r| r.role.name).collect();
            let active = ConnectorStore::new(backend.clone(), audit.clone())?
                .get(integration_id, &roles).await?
                .ok_or_else(|| Error::access_denied("existing connector is not accepted"))?;
            if active.managed_owner.as_deref() != Some(&integration_key) || integration.active_revision != Some(active.resource.revision) {
                return Err(Error::access_denied("connector is not owned by this integration"));
            }
            Condition::Revision { key: existing.key, revision: existing.revision }
        }
        Err(Error::NotFound(_)) => {
            if integration.active_revision.is_some() {
                return Err(Error::access_denied("active connector disappeared"));
            }
            Condition::Absent { key: connector_key.clone() }
        }
        Err(error) => return Err(error),
    };
    let pointer = default_key(cluster);
    let (pointer_check, is_default) = match backend.get(&pointer).await {
        Ok(item) => {
            let selected = accepted_default(audit, &item, cluster).await?;
            (Condition::Revision { key: pointer.clone(), revision: item.revision },
             selected.tenant == tenant && selected.integration_id == integration_id)
        }
        Err(Error::NotFound(_)) => (Condition::Absent {key: pointer.clone()}, false),
        Err(error) => return Err(error),
    };
    let next = expected_revision.checked_add(1).ok_or_else(|| Error::bad_parameter("integration revision exhausted"))?;
    integration.revision = next;
    // Never reuse an active revision on rollback: earlier pending logins stay invalid.
    integration.active_revision = Some(next);
    integration.enabled = true;
    let event = AuditEvent::new(if rollback { "okta.integration.rolled_back" } else { "okta.integration.published" })
        .with("actor", authority.actor()).with("cluster", cluster).with("tenant", tenant)
        .with("integration", integration_id).with("candidate_revision", candidate_revision.to_string())
        .for_operation(operation_id, "commit");
    let release = event.release_ref();
    let integration_bytes = serde_json::to_vec(&Stored { integration: integration.clone(), release: release.clone() })
        .map_err(|_| Error::internal("serialize integration"))?;
    let mut live = candidate.resource;
    live.revision = next;
    live.enabled = true;
    let connector_bytes = serde_json::to_vec(&pw_sso::registry::StoredConnector {
        resource: live, managed_owner: Some(integration_key.clone()),
        material_digest: Some(material_digest), release_ref: release.clone(),
    }).map_err(|_| Error::internal("serialize connector"))?;
    let pointer_bytes = if is_default { Some(serde_json::to_vec(&StoredDefault {
        cluster: cluster.into(), tenant: tenant.into(), integration_id: integration_id.into(),
        connector_revision: next, release: release.clone(),
    }).map_err(|_| Error::internal("serialize default pointer"))?) } else { None };
    let activation_bytes = if rollback { None } else {
        Some(serde_json::to_vec(&ActivationMarker {
            cluster: cluster.into(), tenant: tenant.into(), integration_id: integration_id.into(),
            generation: integration.generation,
            candidate_revision, role_policy_digest: candidate.role_policy,
            material_digest, release,
        }).map_err(|_| Error::internal("serialize activation marker"))?)
    };
    if let Some(step_up) = &step_up {
        admission.extend(step_up.checks.clone());
    }
    admission.commit(|mut checks| async move {
        if let Some(step_up) = step_up {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::internal("clock before epoch"))?.as_secs();
            if now >= step_up.expires_at_unix {
                return Err(Error::access_denied("step-up proof expired"));
            }
            checks.push(step_up.witness);
        }
        checks.push(Condition::Revision { key: integration_key.clone(), revision: item_revision });
        checks.push(connector_check);
        let mut writes = vec![
            Mutation::Put(Item::new(integration_key, integration_bytes)),
            Mutation::Put(Item::new(connector_key, connector_bytes)),
        ];
        checks.extend([pointer_check, evidence_check]);
        if let Some(bytes) = pointer_bytes {
            writes.push(Mutation::Put(Item::new(pointer, bytes)));
        }
        if let Some(bytes) = activation_bytes {
            checks.push(Condition::Absent { key: marker_key.clone() });
            writes.push(Mutation::Put(Item::new(marker_key, bytes)));
        }
        audit.commit(AuditIntent::new(event, checks.clone(), None), Batch {
            operation_id: format!("{operation_id}:publish"), checks, writes,
        }).await?;
        let mut result = integration.projection();
        result.default = is_default;
        Ok(result)
    }).await
}


#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_rbac::{LabelSelector, Role, Rule};

    #[test]
    fn saml_app_grant_requires_the_registered_sp_and_next_signer() -> pw_test_support::TestResult {
        let enrolled = super::super::tests::integration();
        let mut grant: CandidateSecretGrant = serde_json::from_value(serde_json::json!({
            "cluster": enrolled.cluster, "tenant": enrolled.tenant, "integration": enrolled.integration_id,
            "org_origin": enrolled.org_origin, "workforce_app_id": enrolled.workforce_app_id,
            "issuer": "urn:idp", "relying_party": "urn:audience",
            "callback": "https://proxy.test/web/sso/int-1/callback", "metadata_pins": ["env:PIN"]
        }))?;
        let resource: SsoConnectorResource = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "name": enrolled.integration_id, "revision": 0, "kind": "saml",
            "issuer": grant.issuer, "audience": grant.relying_party, "service_provider_issuer": "urn:sp",
            "assertion_consumer_url": grant.callback, "binding": "http_post",
            "signing_certificates": ["env:PIN"], "signing_key_next": "env:NEXT_KEY",
            "signing_certificate_next": "env:NEXT_CERT"
        }))?;
        grant.signing_certificate_next = Some("env:NEXT_CERT".into());
        assert!(!grant.allows(&enrolled, &resource.spec));
        grant.signing_key_next = Some("env:NEXT_KEY".into());
        assert!(!grant.allows(&enrolled, &resource.spec));
        grant.service_provider_issuer = Some("urn:sp".into());
        assert!(grant.allows(&enrolled, &resource.spec));
        grant.signing_certificate_next = None;
        assert!(!grant.allows(&enrolled, &resource.spec));
        Ok(())
    }

    #[test]
    fn credential_delegation_is_app_callback_and_field_specific() -> pw_test_support::TestResult {
        let mut enrolled = super::super::tests::integration();
        let grant: CandidateSecretGrant = serde_json::from_value(serde_json::json!({
            "cluster": enrolled.cluster, "tenant": enrolled.tenant, "integration": enrolled.integration_id,
            "org_origin": enrolled.org_origin, "workforce_app_id": enrolled.workforce_app_id,
            "issuer":"https://provider.test:9443", "relying_party":"workforce",
            "callback":"https://proxy.test/web/sso/int-1/callback", "client_secret":"env:OIDC",
            "signing_key":"env:SAML_KEY"
        }))?;
        let mut resource: SsoConnectorResource = serde_json::from_value(serde_json::json!({
            "schema_version":1, "name":enrolled.integration_id, "revision":1, "kind":"okta_oidc",
            "issuer":grant.issuer, "client_id":grant.relying_party, "client_secret":"env:OIDC",
            "redirect_uri":grant.callback, "client_authentication":"client_secret_basic"
        }))?;
        assert!(grant.allows(&enrolled, &resource.spec));
        enrolled.tenant.push_str("-other");
        assert!(!grant.allows(&enrolled, &resource.spec));
        enrolled.tenant.clone_from(&grant.tenant);
        for (credential, callback) in [("env:SAML_KEY", grant.callback.as_str()),
            ("env:OIDC", "https://other.test/callback")] {
            let SsoConnectorSpec::OktaOidc(spec) = &mut resource.spec else { unreachable!() };
            spec.oidc.client_secret = pw_sso::resource::SecretRef::new(credential)?;
            spec.oidc.redirect_uri = callback.into();
            assert!(!grant.allows(&enrolled, &resource.spec));
        }
        Ok(())
    }

    #[tokio::test]
    async fn draft_does_not_replace_live_login_and_stale_edits_do_not_advance_it(
    ) -> pw_test_support::TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let roles = BackendRoleStore::new(
            backend.clone(),
            audit.clone(),
            vec![Role {
                name: "enrollment".into(),
                allow: vec![Rule {
                    resources: vec![ResourceKind::OktaIntegration],
                    actions: vec![Action::OktaPublish, Action::OktaTest],
                    labels: LabelSelector::default(),
                }],
                deny: vec![],
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            }],
        )
        .await?;
        let authority = OktaAuthority::new(
            backend.clone(),
            Identity {
                username: "operator".into(),
                roles: vec!["enrollment".into()],
                traits: Default::default(),
                mfa_verified: false,
            },
            roles,
        )?;
        let enrollment = super::super::tests::integration();
        let created = put(&backend, &audit, enrollment, 0, &authority, "create").await?;
        let payload: SsoConnectorResource = serde_json::from_value(serde_json::json!({
            "schema_version":1, "name":created.integration_id, "revision":0, "kind":"okta_oidc",
            "issuer":"https://provider.test:9443/oauth2/custom", "client_id":"workforce", "client_secret":"env:WORKFORCE_CLIENT_SECRET",
            "redirect_uri":"https://proxy.test/web/sso/int-1/callback",
            "client_authentication":"client_secret_basic",
            "mappings":[{"claim":"groups","value":"enrollment-operators","roles":["enrollment"]}]
        }))?;
        let allowed = ["enrollment".into()].into_iter().collect();
        let live = crate::sso::put_connector(
            &backend,
            &payload,
            &allowed,
            &audit,
            "existing-operator",
            crate::OperationContext {
                operation_id: "seed-live".to_owned(),
                checks: vec![],
            },
        )
        .await?;
        let mut draft = payload;
        if let SsoConnectorSpec::OktaOidc(spec) = &mut draft.spec {
            spec.oidc.issuer = "https://provider.test:9443/oauth2/replacement".into();
        }
        let target = || RevisionTarget {
            cluster: &created.cluster,
            tenant: &created.tenant,
            integration_id: &created.integration_id,
            expected_revision: created.revision,
        };
        let saved = save(
            &backend,
            &audit,
            &authority,
            target(),
            draft.clone(),
            "draft",
        )
        .await?;
        assert_eq!(saved.candidate_revision, Some(created.revision + 1));
        assert_eq!(saved.active_revision, None);
        assert!(!saved.default);
        let mut rejected = draft.clone();
        rejected.revision = saved.revision;

        if let SsoConnectorSpec::OktaOidc(spec) = &mut rejected.spec {
            spec.oidc.issuer = "https://evil.test/oauth2/custom".into();
        }
        assert!(save(
            &backend,
            &audit,
            &authority,
            RevisionTarget {
                cluster: &created.cluster,
                tenant: &created.tenant,
                integration_id: &created.integration_id,
                expected_revision: saved.revision,
            },
            rejected,
            "rejected-edit",
        )
        .await
        .is_err());
        let current = backend
            .get(&key(
                &created.cluster,
                &created.tenant,
                &created.integration_id,
            ))
            .await?;
        let stored: Stored = serde_json::from_slice(&current.value)?;
        assert_eq!(stored.integration.revision, saved.revision);
        assert_eq!(stored.integration.candidate_revision, Some(saved.revision));

        assert!(
            save(&backend, &audit, &authority, target(), draft, "late-edit")
                .await
                .is_err()
        );
        let registry = ConnectorStore::new(backend.clone(), audit.clone())?;
        assert_eq!(
            registry
                .get(&created.integration_id, &allowed)
                .await?
                .ok_or("live connector vanished")?
                .resource,
            live
        );
        Ok(())
    }
}
