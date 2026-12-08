//! Shared, fail-closed database-access domain model.
//!
//! Resource definitions deliberately contain policy and opaque provider references only. Passwords,
//! private keys, session certificates, and cancellation keys are not representable here.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod credential;
pub use credential::OperatorMountedClientCaProvider;
mod postgres;
pub use postgres::{parse_frontend_frame, PostgresFrontendFrame, MAX_POSTGRES_FRAME_BYTES};

use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// Upper bound on persisted or captured statement text. The protocol codecs must enforce their own
/// frame limit before constructing this bounded value.
pub const MAX_STATEMENT_CAPTURE_BYTES: u32 = 1024 * 1024;
/// A session must have a finite upper bound even when a role grants a longer credential.
pub const MAX_SESSION_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum serialized size accepted for a relay-control envelope before decoding.
pub const MAX_CONTROL_ENVELOPE_BYTES: usize = 64 * 1024;

/// Versioned, resource-scoped open instruction sent only after local admission completes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseOpenV1 {
    pub version: u8,
    pub resource: String,
    pub protocol: DatabaseProtocol,
    pub session_id: String,
    pub requested_database: String,
    pub requested_username: String,
    pub resource_revision: String,
}

impl DatabaseOpenV1 {
    pub const VERSION: u8 = 1;

    pub fn new(
        resource: String,
        protocol: DatabaseProtocol,
        session_id: String,
        requested_database: String,
        requested_username: String,
        resource_revision: String,
    ) -> Result<Self> {
        let envelope = Self {
            version: Self::VERSION,
            resource,
            protocol,
            session_id,
            requested_database,
            requested_username,
            resource_revision,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|e| Error::internal(format!("database open encode: {e}")))?;
        if bytes.len() > MAX_CONTROL_ENVELOPE_BYTES {
            return Err(Error::bad_parameter(
                "database open envelope exceeds size limit",
            ));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL_ENVELOPE_BYTES {
            return Err(Error::bad_parameter(
                "database open envelope exceeds size limit",
            ));
        }
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid database open envelope"))?;
        envelope.validate()?;
        Ok(envelope)
    }

    fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::bad_parameter(
                "unsupported database open envelope version",
            ));
        }
        validate_identifier("database resource name", &self.resource)?;
        validate_identifier("database session id", &self.session_id)?;
        validate_identifier("requested database name", &self.requested_database)?;
        validate_identifier("requested database username", &self.requested_username)?;
        validate_identifier("database resource revision", &self.resource_revision)
    }
}

/// Versioned instruction to cancel an already admitted database session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseCancelV1 {
    pub version: u8,
    pub session_id: String,
}

impl DatabaseCancelV1 {
    pub const VERSION: u8 = 1;

    pub fn new(session_id: String) -> Result<Self> {
        let envelope = Self {
            version: Self::VERSION,
            session_id,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|e| Error::internal(format!("database cancel encode: {e}")))?;
        if bytes.len() > MAX_CONTROL_ENVELOPE_BYTES {
            return Err(Error::bad_parameter(
                "database cancel envelope exceeds size limit",
            ));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL_ENVELOPE_BYTES {
            return Err(Error::bad_parameter(
                "database cancel envelope exceeds size limit",
            ));
        }
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid database cancel envelope"))?;
        envelope.validate()?;
        Ok(envelope)
    }

    fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::bad_parameter(
                "unsupported database cancel envelope version",
            ));
        }
        validate_identifier("database session id", &self.session_id)
    }
}

/// Non-secret context supplied to the resource's configured credential provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamCredentialRequest {
    pub resource: String,
    pub upstream_username: String,
    pub session_id: String,
    pub expires_at: SystemTime,
}

impl UpstreamCredentialRequest {
    pub fn validate(&self) -> Result<()> {
        validate_identifier("database resource name", &self.resource)?;
        validate_identifier("database upstream username", &self.upstream_username)?;
        validate_identifier("database session id", &self.session_id)?;
        if self.expires_at <= SystemTime::now() {
            return Err(Error::bad_parameter(
                "database credential expiry must be in the future",
            ));
        }
        Ok(())
    }
}

/// Per-session upstream client credentials.
///
/// This type intentionally does not implement `Serialize`, `Deserialize`, `Clone`, or ordinary
/// `Debug`: private key material is confined to the live relay path and zeroized on drop.
pub struct UpstreamCredentialV1 {
    pub version: u8,
    pub username: String,
    client_certificate_pem: Zeroizing<Vec<u8>>,
    private_key_pem: Zeroizing<Vec<u8>>,
    pub expires_at: SystemTime,
}

impl std::fmt::Debug for UpstreamCredentialV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamCredentialV1")
            .field("version", &self.version)
            .field("username", &self.username)
            .field("client_certificate_pem", &"<redacted>")
            .field("private_key_pem", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl UpstreamCredentialV1 {
    pub const VERSION: u8 = 1;

    pub fn new(
        username: String,
        client_certificate_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
        expires_at: SystemTime,
    ) -> Result<Self> {
        validate_identifier("database upstream username", &username)?;
        if client_certificate_pem.is_empty() || private_key_pem.is_empty() {
            return Err(Error::bad_parameter(
                "database credential material cannot be empty",
            ));
        }
        if expires_at <= SystemTime::now() {
            return Err(Error::bad_parameter(
                "database credential expiry must be in the future",
            ));
        }
        Ok(Self {
            version: Self::VERSION,
            username,
            client_certificate_pem: Zeroizing::new(client_certificate_pem),
            private_key_pem: Zeroizing::new(private_key_pem),
            expires_at,
        })
    }

    /// Borrow credential material only for immediate TLS-client configuration.
    pub fn client_certificate_pem(&self) -> &[u8] {
        &self.client_certificate_pem
    }

    /// Borrow credential material only for immediate TLS-client configuration.
    pub fn private_key_pem(&self) -> &[u8] {
        &self.private_key_pem
    }

    /// Serialize only for the already-authenticated, encrypted proxy-to-relay channel.
    ///
    /// This method deliberately does not implement Serde on the credential type, preventing
    /// accidental inclusion in audit, recording, config, or ordinary API payloads.
    pub fn encode_for_transport(&self) -> Result<Vec<u8>> {
        let expires_at_secs = self
            .expires_at
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::bad_parameter("database credential expiry predates UNIX epoch"))?
            .as_secs();
        let wire = UpstreamCredentialWire {
            version: self.version,
            username: &self.username,
            client_certificate_pem: self.client_certificate_pem.as_slice(),
            private_key_pem: self.private_key_pem.as_slice(),
            expires_at_secs,
        };
        let bytes = serde_json::to_vec(&wire)
            .map_err(|_| Error::internal("database credential transport encode"))?;
        if bytes.len() > MAX_CONTROL_ENVELOPE_BYTES {
            return Err(Error::bad_parameter(
                "database credential envelope exceeds size limit",
            ));
        }
        Ok(bytes)
    }

    /// Decode credential material received from the already-authenticated encrypted relay channel.
    pub fn decode_from_transport(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL_ENVELOPE_BYTES {
            return Err(Error::bad_parameter(
                "database credential envelope exceeds size limit",
            ));
        }
        let wire: UpstreamCredentialWireOwned = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid database credential envelope"))?;
        if wire.version != Self::VERSION {
            return Err(Error::bad_parameter(
                "unsupported database credential envelope version",
            ));
        }
        let expires_at = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(wire.expires_at_secs))
            .ok_or_else(|| Error::bad_parameter("database credential expiry overflow"))?;
        Self::new(
            wire.username,
            wire.client_certificate_pem,
            wire.private_key_pem,
            expires_at,
        )
    }
}

#[derive(Serialize)]
struct UpstreamCredentialWire<'a> {
    version: u8,
    username: &'a str,
    client_certificate_pem: &'a [u8],
    private_key_pem: &'a [u8],
    expires_at_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamCredentialWireOwned {
    version: u8,
    username: String,
    client_certificate_pem: Vec<u8>,
    private_key_pem: Vec<u8>,
    expires_at_secs: u64,
}

/// Issues per-session upstream credentials from an operator-configured source.
#[async_trait]
pub trait UpstreamCredentialProvider: Send + Sync {
    async fn issue(&self, request: UpstreamCredentialRequest) -> Result<UpstreamCredentialV1>;
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseProtocol {
    PostgreSql,
    MySql,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseResource {
    pub name: String,
    pub enabled: bool,
    pub protocol: DatabaseProtocol,
    pub relay_selector: RelaySelector,
    pub upstream: UpstreamEndpoint,
    pub tls: TlsPolicy,
    pub identity_mapping: IdentityMapping,
    pub database_policy: DatabaseNamePolicy,
    /// An opaque, non-secret provider identifier. Provider credentials never live in this record.
    pub credential_provider: String,
    pub session_policy: SessionPolicy,
    pub capture_policy: CapturePolicy,
}

impl DatabaseResource {
    /// Validate the one configuration model used by all administrative and relay entry points.
    pub fn validate(&self) -> Result<()> {
        validate_identifier("database resource name", &self.name)?;
        self.relay_selector.validate()?;
        self.upstream.validate()?;
        self.tls.validate()?;
        self.identity_mapping.validate()?;
        self.database_policy.validate()?;
        validate_identifier("credential provider", &self.credential_provider)?;
        self.session_policy.validate()?;
        self.capture_policy.validate()?;
        Ok(())
    }

    /// Resolve an effective upstream username exclusively from verified identity traits.
    pub fn resolve_upstream_user(&self, traits: &[(&str, &str)]) -> Option<String> {
        match &self.identity_mapping {
            IdentityMapping::Fixed(user) => Some(user.clone()),
            IdentityMapping::Trait {
                trait_name,
                allowed_users,
            } => traits
                .iter()
                .find(|(name, value)| *name == trait_name && allowed_users.contains(*value))
                .map(|(_, value)| (*value).to_owned()),
        }
    }

    pub fn allows_database(&self, database: &str) -> bool {
        self.database_policy.allows(database)
    }

    /// Classify a validated replacement before it is committed so session managers can apply a
    /// deterministic drain-or-terminate policy.
    pub fn update_effect(&self, replacement: &Self) -> Result<UpdateEffect> {
        self.validate()?;
        replacement.validate()?;
        if self.name != replacement.name {
            return Err(Error::bad_parameter("database resource name is immutable"));
        }
        if self.enabled != replacement.enabled
            || self.protocol != replacement.protocol
            || self.relay_selector != replacement.relay_selector
            || self.upstream != replacement.upstream
            || self.tls != replacement.tls
            || self.identity_mapping != replacement.identity_mapping
            || self.database_policy != replacement.database_policy
            || self.credential_provider != replacement.credential_provider
            || self.session_policy != replacement.session_policy
        {
            Ok(UpdateEffect::TerminateExisting)
        } else {
            Ok(UpdateEffect::NewSessionsOnly)
        }
    }
}

/// One database resource plus the backend's opaque optimistic-concurrency revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredDatabaseResource {
    pub resource: DatabaseResource,
    pub revision: String,
}

impl StoredDatabaseResource {
    pub fn authority_condition(&self) -> Condition {
        Condition::Revision {
            key: resource_key(&self.resource.name),
            revision: self.revision.clone(),
        }
    }
}

/// Inputs for an audited database-resource replacement.
///
/// The borrowed fields retain the caller's operation and authorization identity without
/// allocating; the replacement and checks are moved into the request as they already were into
/// [`DatabaseResourceStore::update_audited`].
pub struct DatabaseResourceUpdateRequest<'a> {
    pub name: &'a str,
    pub expected_revision: &'a str,
    pub replacement: DatabaseResource,
    pub audit: Arc<dyn Log>,
    pub actor: &'a str,
    pub operation_id: &'a str,
    pub checks: Vec<Condition>,
}

/// Durable database-resource state.
///
/// Writers are the admin API, `pathwardctl`, and resource-reconciliation paths. Each obtains the
/// current revision and supplies it to [`Self::compare_and_swap`] or [`Self::disable`]; the backend
/// CAS atomically checks and replaces the item, preventing stale UI/CLI updates from overwriting a
/// concurrent authority change. Session coordinators are readers and react to the resulting watch
/// event in the lifecycle layer; this store never performs a read-then-write update itself.
pub struct DatabaseResourceStore {
    backend: Arc<dyn Backend>,
}

impl DatabaseResourceStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self { backend }
    }

    pub async fn create_audited(
        &self,
        resource: DatabaseResource,
        audit: Arc<dyn Log>,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<StoredDatabaseResource> {
        resource.validate()?;
        let key = resource_key(&resource.name);
        let mut batch_checks = checks.clone();
        batch_checks.push(Condition::Absent { key: key.clone() });
        let batch = Batch {
            operation_id: format!("{operation_id}:state"),
            checks: batch_checks,
            writes: vec![Mutation::Put(Item::new(key, encode_active(&resource)?))],
        };
        let event = AuditEvent::new("database_resource.created")
            .with("actor", actor)
            .with("resource", &resource.name)
            .for_operation(operation_id, "commit");
        let receipt = audit
            .commit(AuditIntent::new(event, checks, None), batch)
            .await?;
        Ok(StoredDatabaseResource {
            resource,
            revision: receipt.committed_revision,
        })
    }

    pub async fn update_audited(
        &self,
        request: DatabaseResourceUpdateRequest<'_>,
    ) -> Result<StoredDatabaseResource> {
        let DatabaseResourceUpdateRequest {
            name,
            expected_revision,
            replacement,
            audit,
            actor,
            operation_id,
            checks,
        } = request;
        let current = self.get(name).await?;
        let effect = current.resource.update_effect(&replacement)?;
        if current.revision != expected_revision {
            return Err(Error::already_exists("database resource revision changed"));
        }
        let mut batch_checks = checks.clone();
        batch_checks.push(Condition::Revision {
            key: resource_key(name),
            revision: expected_revision.to_owned(),
        });
        let batch = Batch {
            operation_id: format!("{operation_id}:state"),
            checks: batch_checks,
            writes: vec![Mutation::Put(Item::new(
                resource_key(name),
                encode_active(&replacement)?,
            ))],
        };
        let event = AuditEvent::new("database_resource.updated")
            .with("actor", actor)
            .with("resource", name)
            .with(
                "session_effect",
                match effect {
                    UpdateEffect::TerminateExisting => "terminate_existing",
                    UpdateEffect::NewSessionsOnly => "new_sessions_only",
                },
            )
            .for_operation(operation_id, "commit");
        let receipt = audit
            .commit(AuditIntent::new(event, checks, None), batch)
            .await?;
        Ok(StoredDatabaseResource {
            resource: replacement,
            revision: receipt.committed_revision,
        })
    }

    pub async fn disable_audited(
        &self,
        name: &str,
        expected_revision: &str,
        audit: Arc<dyn Log>,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<StoredDatabaseResource> {
        let current = self.get(name).await?;
        if current.revision != expected_revision {
            return Err(Error::already_exists("database resource revision changed"));
        }
        let mut disabled = current.resource;
        disabled.enabled = false;
        let mut batch_checks = checks.clone();
        batch_checks.push(Condition::Revision {
            key: resource_key(name),
            revision: expected_revision.to_owned(),
        });
        let batch = Batch {
            operation_id: format!("{operation_id}:state"),
            checks: batch_checks,
            writes: vec![Mutation::Put(Item::new(
                resource_key(name),
                encode_active(&disabled)?,
            ))],
        };
        let event = AuditEvent::new("database_resource.disabled")
            .with("actor", actor)
            .with("resource", name)
            .for_operation(operation_id, "safety");
        let release = event.release_ref();
        let receipt = audit
            .stage(AuditIntent::new(event, checks, None), batch)
            .await?;
        audit.accept(&release).await?;
        Ok(StoredDatabaseResource {
            resource: disabled,
            revision: receipt.commit_revision,
        })
    }

    pub async fn delete_audited(
        &self,
        name: &str,
        expected_revision: &str,
        audit: Arc<dyn Log>,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        let current = self.get(name).await?;
        if current.revision != expected_revision {
            return Err(Error::already_exists("database resource revision changed"));
        }
        let mut batch_checks = checks.clone();
        batch_checks.push(Condition::Revision {
            key: resource_key(name),
            revision: expected_revision.to_owned(),
        });
        let batch = Batch {
            operation_id: format!("{operation_id}:state"),
            checks: batch_checks,
            writes: vec![Mutation::Put(Item::new(
                resource_key(name),
                encode_deleted()?,
            ))],
        };
        let event = AuditEvent::new("database_resource.deleted")
            .with("actor", actor)
            .with("resource", name)
            .for_operation(operation_id, "safety");
        let release = event.release_ref();
        audit
            .stage(AuditIntent::new(event, checks, None), batch)
            .await?;
        audit.accept(&release).await?;
        Ok(())
    }
    pub async fn create(&self, resource: DatabaseResource) -> Result<StoredDatabaseResource> {
        resource.validate()?;
        let key = resource_key(&resource.name);
        let item = Item::new(key.clone(), encode_active(&resource)?);
        match self.backend.create(item).await {
            Ok(created) => decode_stored(created),
            Err(Error::AlreadyExists(_)) => {
                let deleted = self.backend.get(&key).await?;
                match decode_record(&deleted)? {
                    ResourceRecord::Active(_) => Err(Error::already_exists(format!(
                        "database resource {}",
                        resource.name
                    ))),
                    ResourceRecord::Deleted => {
                        let restored = self
                            .backend
                            .compare_and_swap(deleted, Item::new(key, encode_active(&resource)?))
                            .await?;
                        decode_stored(restored)
                    }
                }
            }
            Err(error) => Err(error),
        }
    }

    pub async fn get(&self, name: &str) -> Result<StoredDatabaseResource> {
        validate_identifier("database resource name", name)?;
        decode_stored(self.backend.get(&resource_key(name)).await?)
    }

    pub async fn list(&self) -> Result<Vec<StoredDatabaseResource>> {
        let items = self
            .backend
            .get_range(RESOURCE_PREFIX, RESOURCE_PREFIX_END, 0)
            .await?;
        let mut resources = Vec::with_capacity(items.len());
        for item in items {
            if let ResourceRecord::Active(resource) = decode_record(&item)? {
                resources.push(StoredDatabaseResource {
                    resource: *resource,
                    revision: item.revision,
                });
            }
        }
        Ok(resources)
    }

    /// Atomically replace a resource only when `expected_revision` is current.
    pub async fn compare_and_swap(
        &self,
        name: &str,
        expected_revision: &str,
        replacement: DatabaseResource,
    ) -> Result<StoredDatabaseResource> {
        validate_identifier("database resource name", name)?;
        if expected_revision.is_empty() {
            return Err(Error::bad_parameter(
                "database resource revision is required",
            ));
        }
        if replacement.name != name {
            return Err(Error::bad_parameter(
                "replacement database resource name does not match key",
            ));
        }
        replacement.validate()?;
        let expected = Item {
            key: resource_key(name),
            value: Vec::new(),
            revision: expected_revision.to_owned(),
            expires: None,
        };
        let replace = Item::new(resource_key(name), encode_active(&replacement)?);
        decode_stored(self.backend.compare_and_swap(expected, replace).await?)
    }

    /// Atomically flip only the enabled state. The caller-provided revision prevents a disable from
    /// replacing a concurrent security-policy change.
    pub async fn disable(
        &self,
        name: &str,
        expected_revision: &str,
    ) -> Result<StoredDatabaseResource> {
        let current = self.get(name).await?;
        if current.revision != expected_revision {
            return Err(Error::already_exists("database resource revision changed"));
        }
        let mut disabled = current.resource;
        disabled.enabled = false;
        self.compare_and_swap(name, expected_revision, disabled)
            .await
    }

    /// Atomically replace the reviewed version with a durable tombstone. The backend intentionally
    /// has no conditional delete primitive; a tombstone preserves CAS safety while making the
    /// resource absent to all readers and allows a later create to atomically reuse the name.
    pub async fn delete(&self, name: &str, expected_revision: &str) -> Result<()> {
        let current = self.get(name).await?;
        if current.revision != expected_revision {
            return Err(Error::already_exists("database resource revision changed"));
        }
        let expected = Item {
            key: resource_key(name),
            value: Vec::new(),
            revision: expected_revision.to_owned(),
            expires: None,
        };
        self.backend
            .compare_and_swap(expected, Item::new(resource_key(name), encode_deleted()?))
            .await?;
        Ok(())
    }
}

const RESOURCE_PREFIX: &str = "/database_resources/";
const RESOURCE_PREFIX_END: &str = "/database_resources0";

fn resource_key(name: &str) -> String {
    format!("{RESOURCE_PREFIX}{name}")
}

#[derive(Deserialize, Serialize)]
#[serde(
    deny_unknown_fields,
    rename_all = "snake_case",
    tag = "state",
    content = "resource"
)]
enum ResourceRecord {
    Active(Box<DatabaseResource>),
    Deleted,
}

fn encode_active(resource: &DatabaseResource) -> Result<Vec<u8>> {
    encode_record(&ResourceRecord::Active(Box::new(resource.clone())))
}

fn encode_deleted() -> Result<Vec<u8>> {
    encode_record(&ResourceRecord::Deleted)
}

fn encode_record(record: &ResourceRecord) -> Result<Vec<u8>> {
    serde_json::to_vec(record)
        .map_err(|error| Error::internal(format!("database resource encode: {error}")))
}

fn decode_record(item: &Item) -> Result<ResourceRecord> {
    let record: ResourceRecord = serde_json::from_slice(&item.value)
        .map_err(|error| Error::internal(format!("database resource decode: {error}")))?;
    if let ResourceRecord::Active(resource) = &record {
        resource.validate()?;
    }
    Ok(record)
}

fn decode_stored(item: Item) -> Result<StoredDatabaseResource> {
    match decode_record(&item)? {
        ResourceRecord::Active(resource) => Ok(StoredDatabaseResource {
            resource: *resource,
            revision: item.revision,
        }),
        ResourceRecord::Deleted => Err(Error::not_found("database resource")),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum RelaySelector {
    Named(String),
}

impl RelaySelector {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Named(name) => validate_identifier("relay selector", name),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamEndpoint {
    pub host: String,
    pub port: u16,
}

impl UpstreamEndpoint {
    fn validate(&self) -> Result<()> {
        validate_hostname("upstream host", &self.host)?;
        if self.port == 0 {
            return Err(Error::bad_parameter("upstream port must be non-zero"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsPolicy {
    /// Expected upstream server name. Verification is mandatory and cannot be disabled.
    pub server_name: String,
    /// Opaque reference to an operator-provided CA bundle, never inline PEM or secret material.
    pub ca_bundle_ref: String,
}

impl TlsPolicy {
    fn validate(&self) -> Result<()> {
        validate_hostname("upstream TLS server name", &self.server_name)?;
        validate_identifier("upstream CA bundle reference", &self.ca_bundle_ref)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum IdentityMapping {
    Fixed(String),
    Trait {
        trait_name: String,
        allowed_users: BTreeSet<String>,
    },
}

impl IdentityMapping {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Fixed(user) => validate_identifier("fixed upstream user", user),
            Self::Trait {
                trait_name,
                allowed_users,
            } => {
                validate_identifier("identity trait name", trait_name)?;
                if allowed_users.is_empty() {
                    return Err(Error::bad_parameter(
                        "identity trait mapping requires at least one allowed upstream user",
                    ));
                }
                for user in allowed_users {
                    validate_identifier("allowed upstream user", user)?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum DatabaseNamePolicy {
    Exact(BTreeSet<String>),
}

impl DatabaseNamePolicy {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Exact(names) => {
                if names.is_empty() {
                    return Err(Error::bad_parameter(
                        "database-name policy requires at least one exact database name",
                    ));
                }
                for name in names {
                    validate_identifier("allowed database name", name)?;
                }
                Ok(())
            }
        }
    }

    fn allows(&self, database: &str) -> bool {
        match self {
            Self::Exact(names) => names.contains(database),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicy {
    pub max_ttl_secs: u64,
    pub terminate_existing_on_security_change: bool,
}

impl SessionPolicy {
    fn validate(&self) -> Result<()> {
        if self.max_ttl_secs == 0 || self.max_ttl_secs > MAX_SESSION_TTL_SECS {
            return Err(Error::bad_parameter(format!(
                "database session TTL must be between 1 and {MAX_SESSION_TTL_SECS} seconds"
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapturePolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_statement_capture_bytes")]
    pub max_statement_bytes: u32,
}

impl Default for CapturePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_statement_bytes: default_statement_capture_bytes(),
        }
    }
}

impl CapturePolicy {
    fn validate(&self) -> Result<()> {
        if self.max_statement_bytes == 0 || self.max_statement_bytes > MAX_STATEMENT_CAPTURE_BYTES {
            return Err(Error::bad_parameter(format!(
                "statement capture limit must be between 1 and {MAX_STATEMENT_CAPTURE_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

fn default_statement_capture_bytes() -> u32 {
    4096
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateEffect {
    TerminateExisting,
    NewSessionsOnly,
}

fn validate_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || value.trim() != value
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'/')
    {
        return Err(Error::bad_parameter(format!("invalid {label}")));
    }
    Ok(())
}

fn validate_hostname(label: &str, value: &str) -> Result<()> {
    validate_identifier(label, value)?;
    if value.contains(char::is_whitespace)
        || value.contains('/')
        || value.contains('@')
        || value.contains(':')
        || value.starts_with('.')
        || value.ends_with('.')
    {
        return Err(Error::bad_parameter(format!("invalid {label}")));
    }
    Ok(())
}
