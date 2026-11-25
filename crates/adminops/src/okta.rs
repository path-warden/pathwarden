//! Durable Okta integration enrollment and privilege boundaries.
//!
//! This module deliberately owns only integration policy. Provider workers and account
//! reconciliation consume the accepted projection; they cannot manufacture one by writing raw
//! backend rows.
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_identity::Identity;
use pw_rbac::{Action, BackendRoleStore, Labels, ResourceKind, RoleStore};
use pw_sso::registry::ConnectorStore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub mod assignment;
pub mod candidate;
pub mod governance;
pub mod lifecycle;
pub mod handoff;
pub mod identity;
pub mod login;
pub mod publish_step_up;
pub mod scan;
pub mod schedule;
pub mod workforce;
/// cannot be used in its place; credentials are capability-specific.
pub use pw_okta_client::{Capability as OutboundCapability, ClientConfig as OutboundClientConfig,
    Credential as OutboundCredential, OktaClient as OutboundClient};


/// Authenticated authority for Okta operator actions. The role store is backend-bound and
/// re-evaluated for every command; callers cannot supply ad-hoc grants or actor names.
pub struct OktaAuthority {
    identity: Identity,
    roles: Arc<BackendRoleStore>,
    caller_checks: Option<pw_backend::authority::AdmissionChecks>,
}

impl OktaAuthority {
    /// Bind the authenticated identity and role authority to one backend.
    pub fn new(
        backend: Arc<dyn Backend>,
        identity: Identity,
        store: Arc<BackendRoleStore>,
    ) -> Result<Self> {
        if !store.bound_to(&backend) {
            return Err(Error::bad_parameter(
                "Okta role authority is bound to a different backend",
            ));
        }
        Ok(Self {
            identity,
            roles: store,
            caller_checks: None,
        })
    }

    /// Carry the verified session or certificate predicates through the same commit as policy.
    pub fn from_request(
        backend: Arc<dyn Backend>,
        identity: Identity,
        store: Arc<dyn RoleStore>,
        checks: pw_backend::authority::AdmissionChecks,
    ) -> Result<Self> {
        let store = store.backend_store()
            .ok_or_else(|| Error::access_denied("durable Okta role authority required"))?;
        let mut authority = Self::new(backend, identity, store)?;
        authority.caller_checks = Some(checks);
        Ok(authority)
    }

    async fn authorize(
        &self,
        backend: &Arc<dyn Backend>,
        privilege: Privilege,
        cluster: &str,
        tenant: &str,
        integration: &str,
    ) -> Result<pw_backend::authority::AdmissionChecks> {
        if !self.roles.bound_to(backend) {
            return Err(Error::access_denied(
                "Okta role authority is bound to a different backend",
            ));
        }
        let mut labels = Labels::new();
        labels.insert("cluster".into(), cluster.into());
        labels.insert("tenant".into(), tenant.into());
        labels.insert("integration".into(), integration.into());
        let mut checks = self.roles
            .authority(&self.identity.roles)
            .await?
            .check_access(
                &self.identity,
                ResourceKind::OktaIntegration,
                privilege.action(),
                &labels,
            )?;
        if let Some(caller) = &self.caller_checks {
            checks.extend(caller.clone());
        }
        Ok(checks)
    }

    fn actor(&self) -> &str {
        &self.identity.username
    }
}

const PREFIX: &str = "/okta/integrations/";
const SCHEMA: u32 = 1;

fn part(value: &str) -> String {
    hex::encode(value.as_bytes())
}
fn key(cluster: &str, tenant: &str, id: &str) -> String {
    format!("{PREFIX}{}/{}/{}", part(cluster), part(tenant), part(id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationSource {
    Static,
    Managed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationMode {
    LoginOnly,
    ReadOnly,
    Managed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    Test,
    Publish,
    ViewPersonalData,
    Scan,
    ManageRules,
    Review,
    Reactivate,
    EnableWrites,
    Cleanup,
}

impl Privilege {
    fn action(self) -> Action {
        match self {
            Self::Test => Action::OktaTest,
            Self::Publish => Action::OktaPublish,
            Self::ViewPersonalData => Action::OktaViewPersonalData,
            Self::Scan => Action::OktaScan,
            Self::ManageRules => Action::OktaManageRules,
            Self::Review => Action::OktaReview,
            Self::Reactivate => Action::OktaReactivate,
            Self::EnableWrites => Action::OktaEnableWrites,
            Self::Cleanup => Action::OktaCleanup,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Active,
    Paused,
    Disabled,
}

impl Default for Lifecycle {
    fn default() -> Self { Self::Active }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prerequisites {
    #[serde(default)]
    pub reader: bool,
    #[serde(default)]
    pub writer: bool,
    #[serde(default)]
    pub worker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_policy: Option<schedule::ScanPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integration {
    pub schema_version: u32,
    pub cluster: String,
    pub tenant: String,
    pub integration_id: String,
    pub org_id: String,
    pub org_origin: String,
    pub workforce_app_id: String,
    pub source: IntegrationSource,
    pub mode: IntegrationMode,
    pub revision: u64,
    pub candidate_revision: Option<u64>,
    pub active_revision: Option<u64>,
    pub default: bool,
    pub enabled: bool,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    #[serde(default)]
    pub generation: u64,
    pub prerequisites: Prerequisites,
    /// Optional separate trusted connector required for publishing candidates.
    #[serde(default)]
    pub publish_step_up_connector: Option<String>,
    /// References are persisted, but intentionally never included in [`Projection`].
    #[serde(default)]
    pub reader_credential_ref: Option<String>,
    #[serde(default)]
    pub writer_credential_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Projection {
    pub cluster: String,
    pub tenant: String,
    pub integration_id: String,
    pub org_id: String,
    pub org_origin: String,
    pub workforce_app_id: String,
    pub source: IntegrationSource,
    pub mode: IntegrationMode,
    pub revision: u64,
    pub candidate_revision: Option<u64>,
    pub active_revision: Option<u64>,
    pub default: bool,
    /// Opaque CAS token for the tenant's observed cluster default. Not a candidate revision.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pointer_revision: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    #[serde(default)]
    pub generation: u64,
    pub prerequisites: Prerequisites,
    pub publish_step_up_connector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workforce_sync: Option<schedule::WorkforceSync>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored<T = Integration> {
    integration: T,
    release: ReleaseRef,
}

impl Integration {
    /// First publication (including after re-enrollment) must be possible before
    /// login is enabled. A fenced generation may never prepare or activate a draft.
    fn accepts_candidate(&self) -> bool {
        self.source == IntegrationSource::Managed
            && self.lifecycle == Lifecycle::Active
            && (self.enabled || self.active_revision.is_none())
    }

    fn validate(&self) -> Result<()> {
        if self.schema_version != SCHEMA {
            return Err(Error::bad_parameter("unsupported integration schema"));
        }
        for (label, value) in [
            ("cluster", &self.cluster),
            ("tenant", &self.tenant),
            ("integration id", &self.integration_id),
            ("org id", &self.org_id),
            ("workforce app id", &self.workforce_app_id),
        ] {
            if value.trim().is_empty() {
                return Err(Error::bad_parameter(format!("{label} is empty")));
            }
        }
        if let Some(connector) = self.publish_step_up_connector.as_deref() {
            if connector.trim().is_empty() {
                return Err(Error::bad_parameter("publish step-up connector is empty"));
            }
            if connector == "local" {
                return Err(Error::bad_parameter("publish step-up connector cannot be local"));
            }
            if connector == self.integration_id {
                return Err(Error::bad_parameter(
                    "publish step-up connector must be separate from the managed connector",
                ));
            }
            if connector.len() > 128
                || !connector
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(Error::bad_parameter("invalid publish step-up connector"));
            }
        }
        let origin = reqwest::Url::parse(&self.org_origin)
            .map_err(|_| Error::bad_parameter("invalid management org origin"))?;
        if origin.scheme() != "https" || origin.origin().ascii_serialization() != self.org_origin {
            return Err(Error::bad_parameter(
                "use a canonical HTTPS management org origin without credentials or path",
            ));
        }
        if let Some(policy) = self.prerequisites.scan_policy {
            policy.validate()?;
            if !self.prerequisites.reader || !self.prerequisites.worker {
                return Err(Error::bad_parameter("scheduled sync requires a workforce reader and worker"));
            }
        }
        if self.mode == IntegrationMode::LoginOnly
            && (self.prerequisites.reader
                || self.prerequisites.writer
                || self.prerequisites.worker
                || self.reader_credential_ref.is_some()
                || self.writer_credential_ref.is_some())
        {
            return Err(Error::bad_parameter(
                "login-only integration cannot have workforce prerequisites",
            ));
        }
        if self.mode == IntegrationMode::ReadOnly
            && (self.prerequisites.writer || self.writer_credential_ref.is_some())
        {
            return Err(Error::bad_parameter(
                "read-only integration cannot have a writer",
            ));
        }
        if self.mode == IntegrationMode::Managed
            && (!self.prerequisites.writer
                || self
                    .writer_credential_ref
                    .as_deref()
                    .is_none_or(str::is_empty))
        {
            return Err(Error::bad_parameter(
                "managed integration requires a writer prerequisite",
            ));
        }
        Ok(())
    }
    pub fn projection(&self) -> Projection {
        Projection {
            cluster: self.cluster.clone(),
            tenant: self.tenant.clone(),
            integration_id: self.integration_id.clone(),
            org_id: self.org_id.clone(),
            org_origin: self.org_origin.clone(),
            workforce_app_id: self.workforce_app_id.clone(),
            source: self.source,
            mode: self.mode,
            revision: self.revision,
            candidate_revision: self.candidate_revision,
            active_revision: self.active_revision,
            default: self.default,
            pointer_revision: None,
            enabled: self.enabled,
            lifecycle: self.lifecycle,
            generation: self.generation,
            prerequisites: self.prerequisites.clone(),
            publish_step_up_connector: self.publish_step_up_connector.clone(),
            workforce_sync: None,
        }
    }
}

fn bound(backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>) -> Result<()> {
    if audit.is_bound_to(backend.as_ref()) {
        Ok(())
    } else {
        Err(Error::bad_parameter(
            "audit log is not bound to the integration backend",
        ))
    }
}

async fn accepted(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    item: Item,
    cluster: &str,
    tenant: &str,
    id: &str,
) -> Result<Integration> {
    bound(backend, audit)?;
    let expected = key(cluster, tenant, id);
    if item.key != expected {
        return Err(Error::access_denied("integration coordinates mismatch"));
    }
    let stored: Stored = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("integration is not an accepted envelope"))?;
    if stored.integration.cluster != cluster
        || stored.integration.tenant != tenant
        || stored.integration.integration_id != id
    {
        return Err(Error::access_denied("integration identity mismatch"));
    }
    let receipt = audit.check_release(&stored.release).await?;
    if receipt.committed_revision != item.revision {
        return Err(Error::access_denied(
            "integration publication revision mismatch",
        ));
    }
    stored.integration.validate()?;
    Ok(stored.integration)
}

pub async fn get(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    tenant: &str,
    id: &str,
) -> Result<Option<Integration>> {
    match backend.get(&key(cluster, tenant, id)).await {
        Ok(item) => accepted(backend, audit, item, cluster, tenant, id)
            .await
            .map(Some),
        Err(Error::NotFound(_)) => Err(Error::access_denied("integration is outside tenant scope")),
        Err(error) => Err(error),
    }
}
/// Load an accepted integration together with the exact backend predicate that
/// authenticated consumers must carry through their durable mutation.
pub async fn accepted_snapshot(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    tenant: &str,
    id: &str,
) -> Result<Option<(Integration, Condition)>> {
    let item = match backend.get(&key(cluster, tenant, id)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Err(Error::access_denied("integration is outside tenant scope")),
        Err(error) => return Err(error),
    };
    let integration = accepted(backend, audit, item.clone(), cluster, tenant, id).await?;
    Ok(Some((integration, Condition::Revision { key: item.key, revision: item.revision })))
}


/// The only client-controlled fields on initial enrollment. Pointers, mode and
/// cluster authority cannot be supplied by a Web or CLI client.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewEnrollment {
    pub org_id: String,
    pub org_origin: String,
    pub workforce_app_id: String,
    #[serde(default)]
    pub publish_step_up_connector: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftUpdate {
    pub expected_revision: u64,
    pub resource: pw_sso::resource::SsoConnectorResource,
}

pub async fn enroll(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    target: RevisionTarget<'_>,
    input: NewEnrollment,
    operation_id: &str,
) -> Result<Projection> {
    if target.expected_revision != 0 {
        return Err(Error::bad_parameter("initial enrollment requires revision zero"));
    }
    for segment in [target.tenant, target.integration_id] {
        if segment.is_empty() || segment.len() > 128
            || !segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::bad_parameter("invalid enrollment path component"));
        }
    }
    if target.integration_id == "local" {
        return Err(Error::bad_parameter("local is reserved for password login"));
    }
    let integration = Integration {
        schema_version: SCHEMA,
        cluster: target.cluster.into(),
        tenant: target.tenant.into(),
        integration_id: target.integration_id.into(),
        org_id: input.org_id,
        org_origin: input.org_origin,
        workforce_app_id: input.workforce_app_id,
        source: IntegrationSource::Managed,
        mode: IntegrationMode::LoginOnly,
        revision: 0,
        candidate_revision: None,
        active_revision: None,
        default: false,
        enabled: false,
        lifecycle: Lifecycle::Active,
        generation: 0,
        prerequisites: Prerequisites::default(),
        publish_step_up_connector: input.publish_step_up_connector,
        reader_credential_ref: None,
        writer_credential_ref: None,
    };
    Ok(put(backend, audit, integration, 0, operator, operation_id).await?.projection())
}

/// Check tenant and caller authority before looking up the integration. Fence
/// both its revision and the caller before returning the redacted projection.
pub async fn status(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    cluster: &str,
    tenant: &str,
    id: &str,
) -> Result<Projection> {
    let checks = operator.authorize(backend, Privilege::Test, cluster, tenant, id).await?;
    checks.commit(|mut conditions| async move {
        let item = backend.get(&key(cluster, tenant, id)).await?;
        conditions.push(Condition::Revision {
            key: item.key.clone(),
            revision: item.revision.clone(),
        });
        let integration = accepted(backend, audit, item, cluster, tenant, id).await?;
        let mut value = integration.projection();
        if integration.enabled && integration.prerequisites.worker && integration.prerequisites.reader {
            value.workforce_sync = Some(schedule::health(backend, audit, &integration).await?);
        }
        let pointer = default_key(cluster);
        match backend.get(&pointer).await {
            Ok(item) => {
                let selected = accepted_default(audit, &item, cluster).await?;
                value.default = selected.tenant == tenant && selected.integration_id == id;
                if selected.tenant == tenant {
                    value.pointer_revision = Some(item.revision.clone());
                }
                conditions.push(Condition::Revision { key: pointer, revision: item.revision });
            }
            Err(Error::NotFound(_)) => {
                value.default = false;
                conditions.push(Condition::Absent { key: pointer });
            }
            Err(error) => return Err(error),
        }
        backend.watermark(&conditions).await?;
        Ok(value)
    }).await
}

pub async fn put(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    mut integration: Integration,
    expected_revision: u64,
    authority: &OktaAuthority,
    operation_id: &str,
) -> Result<Integration> {
    let mut admission = authority
        .authorize(
            backend,
            Privilege::Publish,
            &integration.cluster,
            &integration.tenant,
            &integration.integration_id,
        )
        .await?;
    bound(backend, audit)?;
    if integration.lifecycle != Lifecycle::Active {
        return Err(Error::access_denied("use the lifecycle workflow for offboarding"));
    }
    if integration.source != IntegrationSource::Managed {
        return Err(Error::access_denied(
            "static integration is configuration owned",
        ));
    }
    if integration.mode == IntegrationMode::Managed || integration.prerequisites.writer {
        let write_admission = authority
            .authorize(
                backend,
                Privilege::EnableWrites,
                &integration.cluster,
                &integration.tenant,
                &integration.integration_id,
            )
            .await?;
        admission.extend(write_admission);
    }
    // A mode setting is not consent to send writes. The reconciler must also
    // establish ownership and verify a current, scoped write intent.
    let preparing_reader = integration.mode == IntegrationMode::ReadOnly && !integration.enabled;
    if !preparing_reader && integration.mode != IntegrationMode::LoginOnly && integration.active_revision.is_none() {
        return Err(Error::access_denied(
            "workforce enrollment requires an active login integration",
        ));
    }
    integration.validate()?;
    let k = key(
        &integration.cluster,
        &integration.tenant,
        &integration.integration_id,
    );
    let (check, next) = match backend.get(&k).await {
        Ok(item) => {
            let item_revision = item.revision.clone();
            let current = accepted(
                backend,
                audit,
                item,
                &integration.cluster,
                &integration.tenant,
                &integration.integration_id,
            )
            .await?;
            if current.revision != expected_revision {
                return Err(Error::already_exists("integration revision changed"));
            }
            if current.lifecycle != Lifecycle::Active || integration.generation != current.generation {
                return Err(Error::access_denied("integration is fenced by its lifecycle"));
            }
            // A legacy connector may already have issued alias-named credentials. They
            // cannot be safely attributed to an immutable workforce subject after the fact.
            if (current.mode == IntegrationMode::LoginOnly && integration.mode != IntegrationMode::LoginOnly && current.active_revision.is_some())
                || (current.mode != IntegrationMode::LoginOnly && integration.mode == IntegrationMode::LoginOnly)
            {
                return Err(Error::access_denied("workforce identity must be selected before first publication"));
            }
            if current.source != integration.source
                || current.org_id != integration.org_id
                || current.org_origin != integration.org_origin
                || current.workforce_app_id != integration.workforce_app_id
                || current.publish_step_up_connector != integration.publish_step_up_connector
            {
                return Err(Error::bad_parameter(
                    "integration source, organization/app binding and publish step-up policy are immutable",
                ));
            }
            if current.candidate_revision != integration.candidate_revision
                || current.active_revision != integration.active_revision
                || current.default != integration.default
            {
                return Err(Error::access_denied(
                    "candidate, active and default pointers require their dedicated workflow",
                ));
            }
            (
                Condition::Revision {
                    key: k.clone(),
                    revision: item_revision,
                },
                current
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| Error::bad_parameter("integration revision exhausted"))?,
            )
        }
        Err(Error::NotFound(_)) => {
            if expected_revision != 0 {
                return Err(Error::already_exists("integration does not exist"));
            }
            if integration.generation != 0 {
                return Err(Error::bad_parameter("new enrollment must start at generation zero"));
            }
            if integration.mode != IntegrationMode::LoginOnly {
                return Err(Error::access_denied(
                    "enroll in login-only mode before adding workforce capabilities",
                ));
            }
            if integration.candidate_revision.is_some()
                || integration.active_revision.is_some()
                || integration.default
            {
                return Err(Error::access_denied(
                    "new integration pointers require a proven workflow",
                ));
            }
            (Condition::Absent { key: k.clone() }, 1)
        }
        Err(error) => return Err(error),
    };
    integration.revision = next;
    let event = AuditEvent::new("okta.integration.changed")
        .with("actor", authority.actor())
        .with("tenant", &integration.tenant)
        .with("cluster", &integration.cluster)
        .with("integration", &integration.integration_id)
        .with("revision", next.to_string())
        .for_operation(operation_id, "commit");
    let release = event.release_ref();
    let bytes = serde_json::to_vec(&Stored {
        integration: integration.clone(),
        release,
    })
    .map_err(|_| Error::internal("serialize integration"))?;
    admission
        .commit(|mut checks| async move {
            checks.push(check);
            audit
                .commit(
                    AuditIntent::new(event, checks.clone(), None),
                    Batch {
                        operation_id: format!("{operation_id}:state"),
                        checks,
                        writes: vec![Mutation::Put(Item::new(k, bytes))],
                    },
                )
                .await?;
            Ok(integration)
        })
        .await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredDefault {
    pub(crate) cluster: String,
    pub(crate) tenant: String,
    pub(crate) integration_id: String,
    pub(crate) connector_revision: u64,
    pub(crate) release: ReleaseRef,
}

pub(crate) fn default_key(cluster: &str) -> String {
    format!("/okta/default/{}", part(cluster))
}

pub struct RevisionTarget<'a> {
    pub cluster: &'a str,
    pub tenant: &'a str,
    pub integration_id: &'a str,
    pub expected_revision: u64,
}

pub async fn set_default_verified(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    target: RevisionTarget<'_>,
    expected_pointer_revision: Option<&str>,
    operator: &OktaAuthority,
    operation_id: &str,
) -> Result<Integration> {
    let RevisionTarget {
        cluster,
        tenant,
        integration_id,
        expected_revision,
    } = target;
    let mut admission = operator
        .authorize(backend, Privilege::Publish, cluster, tenant, integration_id)
        .await?;
    let integration_key = key(cluster, tenant, integration_id);
    let integration_item = backend.get(&integration_key).await?;
    let integration_revision = integration_item.revision.clone();
    let integration = accepted(
        backend,
        audit,
        integration_item,
        cluster,
        tenant,
        integration_id,
    )
    .await?;
    if integration.revision != expected_revision
        || !integration.enabled
        || integration.lifecycle != Lifecycle::Active
    {
        return Err(Error::already_exists(
            "integration revision changed or integration is not active",
        ));
    }
    // Publishing operators need not themselves hold every role a connector maps to.
    // The fresh authorization above includes the global role-catalog generation.
    let connector_roles = operator
        .roles
        .list()
        .await?
        .into_iter()
        .map(|r| r.role.name)
        .collect();
    let connector_authority = ConnectorStore::new(backend.clone(), audit.clone())?
        .get(integration_id, &connector_roles)
        .await?
        .ok_or_else(|| Error::not_found("active connector not found"))?;
    if integration.integration_id != connector_authority.resource.name
        || !connector_authority.resource.enabled
        || integration.active_revision != Some(connector_authority.resource.revision)
        || connector_authority.managed_owner.as_deref() != Some(&integration_key)
    {
        return Err(Error::access_denied(
            "connector is not the accepted active integration revision owned by this enrollment",
        ));
    }
    let pointer = default_key(cluster);
    let pointer_check = match backend.get(&pointer).await {
        Ok(item) => {
            let previous = accepted_default(audit, &item, cluster).await?;
            if previous.tenant != tenant {
                return Err(Error::access_denied(
                    "default belongs to a different tenant",
                ));
            }
            if expected_pointer_revision != Some(item.revision.as_str()) {
                return Err(Error::already_exists("default selection changed"));
            }
            if previous.integration_id != integration_id {
                admission.extend(
                    operator
                        .authorize(
                            backend,
                            Privilege::Publish,
                            cluster,
                            tenant,
                            &previous.integration_id,
                        )
                        .await?,
                );
            }
            Condition::Revision {
                key: pointer.clone(),
                revision: item.revision,
            }
        }
        Err(Error::NotFound(_)) if expected_pointer_revision.is_some() => {
            return Err(Error::already_exists("default selection changed"));
        }
        Err(Error::NotFound(_)) => Condition::Absent {
            key: pointer.clone(),
        },
        Err(error) => return Err(error),
    };
    let integration_check = Condition::Revision {
        key: integration_key,
        revision: integration_revision,
    };
    let event = AuditEvent::new("okta.integration.default_changed")
        .with("actor", operator.actor())
        .with("cluster", cluster)
        .with("tenant", tenant)
        .with("integration", integration_id)
        .with(
            "connector_revision",
            connector_authority.resource.revision.to_string(),
        )
        .for_operation(operation_id, "commit");
    let release = event.release_ref();
    let value = serde_json::to_vec(&StoredDefault {
        cluster: cluster.into(),
        tenant: tenant.into(),
        integration_id: integration_id.into(),
        connector_revision: connector_authority.resource.revision,
        release,
    })
    .map_err(|_| Error::internal("serialize default pointer"))?;
    admission
        .commit(|mut checks| async move {
            checks.push(pointer_check);
            checks.push(integration_check);
            checks.push(connector_authority.check);
            audit
                .commit(
                    AuditIntent::new(event, checks.clone(), None),
                    Batch {
                        operation_id: format!("{operation_id}:default"),
                        checks,
                        writes: vec![Mutation::Put(Item::new(pointer, value))],
                    },
                )
                .await?;
            let mut result = integration;
            result.default = true;
            Ok(result)
        })
        .await
}

/// Restore the chooser after a first migration. No provider call or successful
/// IdP login is required to recover from an unavailable selected connector.
pub async fn clear_default_verified(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    target: RevisionTarget<'_>,
    expected_pointer_revision: &str,
    operator: &OktaAuthority,
    operation_id: &str,
) -> Result<Integration> {
    let RevisionTarget { cluster, tenant, integration_id, expected_revision } = target;
    let admission = operator.authorize(backend, Privilege::Publish, cluster, tenant, integration_id).await?;
    let item = backend.get(&key(cluster, tenant, integration_id)).await?;
    let integration_guard = Condition::Revision { key: item.key.clone(), revision: item.revision.clone() };
    let mut integration = accepted(backend, audit, item, cluster, tenant, integration_id).await?;
    if integration.revision != expected_revision {
        return Err(Error::already_exists("integration revision changed"));
    }
    let pointer = backend.get(&default_key(cluster)).await?;
    let selected = accepted_default(audit, &pointer, cluster).await?;
    if selected.tenant != tenant || selected.integration_id != integration_id {
        return Err(Error::access_denied("integration does not own the default"));
    }
    if pointer.revision != expected_pointer_revision {
        return Err(Error::already_exists("default selection changed"));
    }
    let event = AuditEvent::new("okta.integration.default_cleared")
        .with("actor", operator.actor())
        .with("cluster", cluster)
        .with("tenant", tenant)
        .with("integration", integration_id)
        .for_operation(operation_id, "commit");
    admission.commit(|mut checks| async move {
        checks.push(integration_guard);
        checks.push(Condition::Revision { key: pointer.key.clone(), revision: pointer.revision.clone() });
        audit.commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: format!("{operation_id}:clear-default"),
                checks,
                writes: vec![Mutation::Delete { key: pointer.key, expected_revision: Some(pointer.revision) }],
            },
        ).await?;
        integration.default = false;
        Ok(integration)
    }).await
}

#[derive(Debug, Clone, Serialize)]
pub struct DefaultSelection {
    pub integration_id: String,
    pub connector_revision: u64,
    pub pointer_revision: String,
}

/// Enrollment status only. Login must independently verify the live connector before release.
pub async fn default_selection(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    tenant: &str,
) -> Result<Option<DefaultSelection>> {
    bound(backend, audit)?;
    let item = match backend.get(&default_key(cluster)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let stored = accepted_default(audit, &item, cluster).await?;
    Ok((stored.tenant == tenant).then_some(DefaultSelection {
        integration_id: stored.integration_id,
        connector_revision: stored.connector_revision,
        pointer_revision: item.revision,
    }))
}

/// Resolve the public cluster login preference. Only an absent pointer means "no
/// default": a broken selection must not silently send a user to another IdP.
/// The login entry point must still verify the named live provider at this revision.
pub async fn login_default(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
) -> Result<Option<(String, u64)>> {
    bound(backend, audit)?;
    let item = match backend.get(&default_key(cluster)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let pointer = accepted_default(audit, &item, cluster).await?;
    // Empty tenant is reserved for a generic pointer. Managed enrollment
    // coordinates forbid it. Old readers therefore fail closed on a new writer.
    if pointer.tenant.is_empty() {
        let key = format!(
            "{}{}",
            pw_sso::registry::SSO_CONNECTOR_PREFIX,
            pointer.integration_id
        );
        let active = backend.get(&key).await?;
        let stored: pw_sso::registry::StoredConnector = serde_json::from_slice(&active.value)
            .map_err(|_| Error::access_denied("invalid default connector"))?;
        if active.revision != item.revision
            || stored.release_ref != pointer.release
            || stored.resource.name != pointer.integration_id
            || !stored.resource.enabled
            || stored.resource.revision != pointer.connector_revision
            || stored.managed_owner.is_some()
            || stored.material_digest.is_none()
        {
            return Err(Error::access_denied(
                "default connector no longer matches tested activation",
            ));
        }
        return Ok(Some((pointer.integration_id, pointer.connector_revision)));
    }
    let integration = get(backend, audit, cluster, &pointer.tenant, &pointer.integration_id)
        .await?
        .ok_or_else(|| Error::access_denied("default integration is unavailable"))?;
    if !integration.enabled || integration.active_revision != Some(pointer.connector_revision) {
        return Err(Error::access_denied("default integration is no longer active"));
    }
    Ok(Some((pointer.integration_id, pointer.connector_revision)))
}

pub(crate) async fn accepted_default(
    audit: &Arc<dyn Log>,
    item: &Item,
    cluster: &str,
) -> Result<StoredDefault> {
    let stored: StoredDefault = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("default pointer is not an accepted envelope"))?;
    if stored.cluster != cluster
        || (!stored.tenant.is_empty() && stored.tenant.trim().is_empty())
        || stored.integration_id.trim().is_empty()
        || stored.connector_revision == 0
    {
        return Err(Error::access_denied("default pointer scope is invalid"));
    }
    let receipt = audit.check_release(&stored.release).await?;
    if receipt.committed_revision != item.revision {
        return Err(Error::access_denied("default pointer publication mismatch"));
    }
    Ok(stored)
}
/// Read the single cluster default through its accepted, signed release envelope.
/// This is the shared pointer read used by generic lifecycle operations.
pub(crate) async fn default_pointer_snapshot(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
) -> Result<Option<(StoredDefault, Condition)>> {
    let pointer = match backend.get(&default_key(cluster)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let selected = accepted_default(audit, &pointer, cluster).await?;
    Ok(Some((
        selected,
        Condition::Revision {
            key: pointer.key,
            revision: pointer.revision,
        },
    )))
}
pub async fn list(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    tenant: &str,
) -> Result<Vec<Projection>> {
    let selected = default_selection(backend, audit, cluster, tenant).await?;
    let start = format!("{PREFIX}{}/{}/", part(cluster), part(tenant));
    let end = format!("{}0", start.trim_end_matches('/'));
    let mut result = Vec::new();
    for item in backend.get_range(&start, &end, 0).await? {
        let id = item
            .key
            .rsplit('/')
            .next()
            .ok_or_else(|| Error::access_denied("invalid integration key"))?;
        let id_bytes =
            hex::decode(id).map_err(|_| Error::access_denied("invalid integration key"))?;
        let id = String::from_utf8(id_bytes)
            .map_err(|_| Error::access_denied("invalid integration key"))?;
        let mut projection = accepted(backend, audit, item, cluster, tenant, &id)
            .await?
            .projection();
        projection.default = selected
            .as_ref()
            .is_some_and(|pointer| pointer.integration_id == id);
        result.push(projection);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_identity::Identity;
    use pw_rbac::{Action, BackendRoleStore, LabelSelector, Role, Rule};
    use std::collections::BTreeMap;

    pub(super) fn integration() -> Integration {
        Integration {
            schema_version: SCHEMA,
            cluster: "cluster-a".into(),
            tenant: "tenant-a".into(),
            integration_id: "int-1".into(),
            org_id: "org-1".into(),
            org_origin: "https://provider.test:9443".into(),
            workforce_app_id: "app-1".into(),
            source: IntegrationSource::Managed,
            mode: IntegrationMode::LoginOnly,
            revision: 0,
            candidate_revision: None,
            active_revision: None,
            default: false,
            enabled: true,
            lifecycle: Lifecycle::Active,
            generation: 0,
            prerequisites: Prerequisites::default(),
            publish_step_up_connector: None,
            reader_credential_ref: None,
            writer_credential_ref: None,
        }
    }

    pub(super) async fn operator(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        actions: Vec<Action>,
        roles: Vec<String>,
    ) -> pw_errs::Result<OktaAuthority> {
        let role = Role {
            name: "okta-operator".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::OktaIntegration],
                actions,
                labels: LabelSelector(BTreeMap::new()),
            }],
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let store = BackendRoleStore::new(backend.clone(), audit.clone(), vec![]).await?;
        store
            .put_audited(
                role,
                audit,
                AuditIntent::new(AuditEvent::new("role.saved"), vec![], None),
            )
            .await?;
        OktaAuthority::new(
            backend,
            Identity {
                username: "operator".into(),
                roles,
                traits: BTreeMap::new(),
                mfa_verified: false,
            },
            store,
        )
    }

    #[tokio::test]
    async fn durable_cas_binding_redaction_and_audit() -> pw_errs::Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let unauthorized = operator(
            backend.clone(),
            audit.clone(),
            vec![Action::OktaTest],
            vec!["okta-operator".into()],
        )
        .await?;
        assert!(
            put(&backend, &audit, integration(), 0, &unauthorized, "denied")
                .await
                .is_err()
        );
        assert!(list(&backend, &audit, "cluster-a", "tenant-a")
            .await?
            .is_empty());

        let authority = operator(
            backend.clone(),
            audit.clone(),
            vec![Action::OktaPublish],
            vec!["okta-operator".into()],
        )
        .await?;
        let mut enrollment = integration();
        enrollment.publish_step_up_connector = Some("workforce-idp".into());
        let created = put(&backend, &audit, enrollment, 0, &authority, "op-1").await?;
        assert_eq!(created.revision, 1);
        assert!(!audit
            .search(Some("okta.integration.changed".into()), 10)
            .await?
            .is_empty());

        let mut stale = created.clone();
        stale.default = false;
        assert!(matches!(
            put(&backend, &audit, stale, 0, &authority, "op-stale").await,
            Err(Error::AlreadyExists(_))
        ));

        let mut retarget = created.clone();
        retarget.org_id = "other-org".into();
        assert!(
            put(&backend, &audit, retarget, 1, &authority, "op-retarget")
                .await
                .is_err()
        );
        let mut downgrade = created.clone();
        downgrade.publish_step_up_connector = None;
        assert!(matches!(
            put(&backend, &audit, downgrade, 1, &authority, "op-downgrade").await,
            Err(Error::BadParameter(_))
        ));
        authority
            .roles
            .delete_audited(
                "okta-operator",
                audit.clone(),
                AuditIntent::new(AuditEvent::new("role.deleted"), vec![], None),
            )
            .await?;
        assert!(matches!(
            put(
                &backend,
                &audit,
                created.clone(),
                1,
                &authority,
                "op-revoked"
            )
            .await,
            Err(Error::AccessDenied(_))
        ));
        assert_eq!(
            get(&backend, &audit, "cluster-a", "tenant-a", "int-1")
                .await?
                .ok_or_else(|| Error::not_found("missing integration"))?
                .org_id,
            "org-1"
        );
        assert_eq!(
            get(&backend, &audit, "cluster-a", "tenant-a", "int-1")
                .await?
                .ok_or_else(|| Error::not_found("missing integration"))?
                .revision,
            1
        );
        assert_eq!(
            list(&backend, &audit, "cluster-a", "tenant-a").await?,
            vec![created.projection()]
        );
        assert!(get(&backend, &audit, "cluster-a", "tenant-b", "int-1")
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reopening_database_retains_authority_and_audit() -> pw_test_support::TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("okta.sqlite");
        let path = path.to_str().ok_or("non-UTF-8 temporary directory")?;
        let expected = {
            let backend: Arc<dyn Backend> = pw_backend_sqlite::SqliteBackend::open(path).await?;
            let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
            let authority = operator(
                backend.clone(),
                audit.clone(),
                vec![Action::OktaPublish],
                vec!["okta-operator".into()],
            )
            .await?;
            put(&backend, &audit, integration(), 0, &authority, "create")
                .await?
                .projection()
        };
        let backend: Arc<dyn Backend> = pw_backend_sqlite::SqliteBackend::open(path).await?;
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        assert_eq!(
            list(&backend, &audit, "cluster-a", "tenant-a").await?,
            vec![expected]
        );
        Ok(())
    }

    #[tokio::test]
    async fn mode_boundaries_require_explicit_prerequisites() -> pw_test_support::TestResult {
        let mut login = integration();
        login.prerequisites.reader = true;
        assert!(login.validate().is_err());
        let mut managed = integration();
        managed.mode = IntegrationMode::Managed;
        assert!(managed.validate().is_err());
        managed.prerequisites.writer = true;
        assert!(managed.validate().is_err());
        managed.reader_credential_ref = Some("secret/reader".into());
        managed.writer_credential_ref = Some("secret/writer".into());
        assert!(managed.validate().is_ok());
        let projection = serde_json::to_value(managed.projection())?;
        assert!(projection.get("reader_credential_ref").is_none());
        assert!(projection.get("writer_credential_ref").is_none());
        Ok(())
    }
}
