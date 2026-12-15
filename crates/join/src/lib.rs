//! Join-token validation and per-IP rate limiting (design.md §3.5; Requirement 5).
//!
//! Validation order is timing-conscious: bcrypt is run against **every** configured token (no
//! early break) so the work is constant regardless of which token matched or whether any did.
//! After a match is identified, expiry and name allowlists are checked. Durable join operations
//! atomically consume single-use sources with their accepted effect transition, preserving both
//! consumption and actor-bound recovery across restarts.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod k8s;
mod node_tokens;
mod operation;
mod ratelimit;

pub use k8s::{
    K8sBotProfile, K8sGrant, K8sJoinToken, VerifiedK8sProof, K8S_BOT_ISSUE_AUDIENCE,
    K8S_BOT_JOIN_AUDIENCE,
};
pub use node_tokens::{NodeTokenRecord, NodeTokenStore};
pub use operation::{
    JoinOperation, JoinOperationState, JoinOperationStore, JoinPublicOutcome, PreparedJoin,
};
pub use ratelimit::RateLimiter;

use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use ring::digest::{Context, SHA256};
use std::io::Write;
use std::sync::Arc;
use std::time::SystemTime;

const AUTHORITY_PREFIX: &str = "/join_tokens/authority/";

/// The join credential protocol used for a proposed target.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinMethod {
    #[default]
    Token,
    Kubernetes,
}

impl JoinMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Kubernetes => "kubernetes",
        }
    }
}

/// Exactly one canonical identity target proposed by a joiner.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "kind",
    content = "name",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum JoinTarget {
    Node(String),
    Bot(String),
    Relay(String),
    TrustedCluster(String),
    KubernetesServiceAccount(String),
}

impl JoinTarget {
    pub fn name(&self) -> &str {
        match self {
            Self::Node(name)
            | Self::Bot(name)
            | Self::Relay(name)
            | Self::TrustedCluster(name)
            | Self::KubernetesServiceAccount(name) => name,
        }
    }
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Node(_) => "node",
            Self::Bot(_) => "bot",
            Self::Relay(_) => "relay",
            Self::TrustedCluster(_) => "trusted_cluster",
            Self::KubernetesServiceAccount(_) => "kubernetes_service_account",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinCtx {
    pub token: String,
    #[serde(default)]
    pub method: JoinMethod,
    pub target: JoinTarget,
}

impl JoinCtx {
    pub fn validate(&self) -> Result<()> {
        let name = self.target.name();
        let kubernetes_name = matches!(self.target, JoinTarget::KubernetesServiceAccount(_));
        if name.is_empty()
            || name.len() > 253
            || !name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || b == b'-'
                    || b == b'_'
                    || b == b'.'
                    || (kubernetes_name && b == b':')
            })
            || name != name.trim()
            || name.contains("..")
        {
            return Err(Error::bad_parameter("invalid join target name"));
        }
        match self.method {
            JoinMethod::Kubernetes
                if !matches!(self.target, JoinTarget::KubernetesServiceAccount(_)) =>
            {
                Err(Error::access_denied(
                    "kubernetes method requires service account target",
                ))
            }
            JoinMethod::Token if matches!(self.target, JoinTarget::KubernetesServiceAccount(_)) => {
                Err(Error::access_denied(
                    "token method cannot target service account",
                ))
            }
            _ => Ok(()),
        }
    }
    pub fn actor(&self) -> String {
        token_actor(&self.token)
    }
}

fn validate_token_target(
    target: &JoinTarget,
    kind: TokenKind,
    node_names: &[String],
    bot_names: &[String],
) -> Result<()> {
    let allowed = match (kind, target) {
        (TokenKind::Node, JoinTarget::Node(_) | JoinTarget::Relay(_)) if bot_names.is_empty() => {
            node_names
        }
        (TokenKind::Node, JoinTarget::Bot(_)) if node_names.is_empty() => bot_names,
        (TokenKind::TrustedCluster, JoinTarget::TrustedCluster(_)) if bot_names.is_empty() => {
            node_names
        }
        _ => return Err(Error::access_denied("join token target kind mismatch")),
    };
    if !allowed.is_empty() && !allowed.iter().any(|name| name == target.name()) {
        return Err(Error::access_denied("join target name not allowed"));
    }
    Ok(())
}

/// What a join token is allowed to bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    #[default]
    Node,
    TrustedCluster,
}
/// A configured join token with a bcrypt verifier and stable domain-separated source digest.
#[derive(Clone)]
pub struct AllowedToken {
    pub value_hash: String,
    pub roles: Vec<String>,
    pub impersonate_roles: Vec<String>,
    pub single_use: bool,
    pub expires_at: Option<SystemTime>,
    pub allowed_node_names: Vec<String>,
    pub allowed_bot_names: Vec<String>,
    pub kind: TokenKind,
    source_id: String,
    authorization: Option<Authorization>,
}
#[derive(Clone)]
struct Authorization {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    release: ReleaseRef,
    scope_hash: String,
    value_hash: String,
    authority_key: String,
    authority_revision: String,
    receipt_revision: String,
    expires_at: Option<SystemTime>,
}

#[derive(serde::Serialize)]
struct GrantDescriptor<'a> {
    source_id: &'a str,
    roles: &'a [String],
    impersonate_roles: &'a [String],
    single_use: bool,
    expires_at: Option<SystemTime>,
    allowed_node_names: &'a [String],
    allowed_bot_names: &'a [String],
    kind: TokenKind,
}

impl AllowedToken {
    /// Build from a plaintext secret, hashing it at the given bcrypt cost (production: 12).
    pub fn from_plaintext(plaintext: &str, roles: Vec<String>, cost: u32) -> Result<Self> {
        let value_hash = bcrypt::hash(plaintext, cost)
            .map_err(|e| Error::internal(format!("bcrypt hash: {e}")))?;
        let mut source = Context::new(&SHA256);
        source.update(b"join-source-v1\0");
        source.update(plaintext.as_bytes());
        let source_id = hex::encode(source.finish().as_ref());
        Ok(AllowedToken {
            value_hash,
            roles,
            impersonate_roles: Vec::new(),
            single_use: false,
            expires_at: None,
            allowed_node_names: Vec::new(),
            allowed_bot_names: Vec::new(),
            kind: TokenKind::Node,
            source_id,
            authorization: None,
        })
    }

    fn descriptor(&self) -> GrantDescriptor<'_> {
        GrantDescriptor {
            source_id: &self.source_id,
            roles: &self.roles,
            impersonate_roles: &self.impersonate_roles,
            single_use: self.single_use,
            expires_at: self.expires_at,
            allowed_node_names: &self.allowed_node_names,
            allowed_bot_names: &self.allowed_bot_names,
            kind: self.kind,
        }
    }

    fn grant_hash(&self) -> Result<String> {
        struct HashWriter(Context);
        impl Write for HashWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut writer = HashWriter(Context::new(&SHA256));
        serde_json::to_writer(&mut writer, &self.descriptor())
            .map_err(|e| Error::bad_parameter(format!("join grant encoding: {e}")))?;
        Ok(hex::encode(writer.0.finish().as_ref()))
    }

    /// Attach durable, same-backend release evidence to this configured grant.
    pub async fn authorize(
        mut self,
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        operation_id: &str,
        actor: &str,
    ) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied("join audit is not bound to backend"));
        }
        if operation_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("join authorization identity is empty"));
        }
        let scope_hash = self.grant_hash()?;
        let authority_key = format!("{AUTHORITY_PREFIX}{}", self.source_id);
        let descriptor = serde_json::to_vec(&self.descriptor())
            .map_err(|error| Error::bad_parameter(format!("join grant encoding: {error}")))?;
        let existing = match backend.get(&authority_key).await {
            Ok(item) => Some(item),
            Err(Error::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        let reusable = if let Some(item) = &existing {
            let (release, stored_hash, stored_descriptor): (ReleaseRef, String, Vec<u8>) =
                serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid join authority"))?;
            let receipt = audit.check_release(&release).await?;
            if receipt.committed_revision != item.revision
                || receipt.scope_hash.as_deref() != Some(stored_hash.as_str())
            {
                return Err(Error::access_denied("join authority evidence mismatch"));
            }
            if stored_hash == scope_hash && stored_descriptor == descriptor {
                Some((release, receipt))
            } else {
                None
            }
        } else {
            None
        };
        let (release, receipt) = match reusable {
            Some(accepted) => accepted,
            None => {
                let event = AuditEvent::new("join.token.authorized")
                    .for_operation(operation_id, "grant")
                    .with("actor", actor)
                    .with("scope_hash", scope_hash.clone())
                    .with("authority_key", authority_key.clone());
                let release = event.release_ref();
                let authority =
                    serde_json::to_vec(&(&release, &scope_hash, &descriptor)).map_err(|error| {
                        Error::internal(format!("join authority encoding: {error}"))
                    })?;
                let check = match &existing {
                    Some(item) => Condition::Revision {
                        key: authority_key.clone(),
                        revision: item.revision.clone(),
                    },
                    None => Condition::Absent {
                        key: authority_key.clone(),
                    },
                };
                let mut item = Item::new(authority_key.clone(), authority);
                item.expires = self.expires_at;
                audit
                    .commit(
                        AuditIntent::new(event, vec![], self.expires_at),
                        Batch {
                            operation_id: operation_id.to_owned(),
                            checks: vec![check],
                            writes: vec![Mutation::Put(item)],
                        },
                    )
                    .await?;
                let receipt = audit.check_release(&release).await?;
                (release, receipt)
            }
        };
        let authority_item = backend.get(&authority_key).await?;
        if authority_item.revision != receipt.committed_revision
            || receipt.scope_hash.as_deref() != Some(scope_hash.as_str())
        {
            return Err(Error::access_denied("join authorization revision mismatch"));
        }
        self.authorization = Some(Authorization {
            backend,
            audit,
            release,
            scope_hash,
            value_hash: self.value_hash.clone(),
            authority_key,
            authority_revision: authority_item.revision,
            receipt_revision: receipt.committed_revision,
            expires_at: self.expires_at,
        });
        Ok(self)
    }

    /// Revoke static authorities no longer present in the active startup configuration.
    pub async fn retain_authorities(
        tokens: &[Self],
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        operation_id: &str,
        actor: &str,
    ) -> Result<()> {
        if operation_id.is_empty() || actor.is_empty() || !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied(
                "invalid join authority reconciliation",
            ));
        }
        let mut retained = std::collections::HashSet::with_capacity(tokens.len());
        for token in tokens {
            let authorization = token
                .authorization
                .as_ref()
                .ok_or_else(|| Error::access_denied("unbound configured join token"))?;
            if !Arc::ptr_eq(&authorization.backend, &backend) {
                return Err(Error::access_denied("join authority backend mismatch"));
            }
            audit.check_release(&authorization.release).await?;
            retained.insert(authorization.authority_key.as_str());
        }
        let end = format!("{AUTHORITY_PREFIX}\u{10ffff}");
        // `get_range` is inclusive at its lower bound. Keep the last key as the
        // continuation cursor and skip its repeated row on the next page instead
        // of appending a NUL sentinel, which PostgreSQL TEXT rejects.
        let mut cursor = AUTHORITY_PREFIX.to_owned();
        let mut continuing = false;
        loop {
            let items = backend.get_range(&cursor, &end, 256).await?;
            let Some(last) = items.last() else {
                return Ok(());
            };
            if continuing && last.key == cursor {
                return Ok(());
            }
            let next_cursor = last.key.clone();
            for item in items {
                if continuing && item.key == cursor {
                    continue;
                }
                if retained.contains(item.key.as_str())
                    || item.key == "/join_tokens/authority/kubernetes"
                {
                    continue;
                }
                let mut id = Context::new(&SHA256);
                id.update(operation_id.as_bytes());
                id.update(b"\0");
                id.update(item.key.as_bytes());
                let revoke_id = hex::encode(id.finish().as_ref());
                let event = AuditEvent::new("join.token.revoked")
                    .for_operation(&revoke_id, "grant-revoked")
                    .with("actor", actor)
                    .with("authority_key", item.key.clone());
                audit
                    .commit(
                        AuditIntent::new(event, vec![], None),
                        Batch {
                            operation_id: revoke_id,
                            checks: vec![Condition::Revision {
                                key: item.key.clone(),
                                revision: item.revision.clone(),
                            }],
                            writes: vec![Mutation::Delete {
                                key: item.key,
                                expected_revision: Some(item.revision),
                            }],
                        },
                    )
                    .await?;
            }
            cursor = next_cursor;
            continuing = true;
        }
    }
    pub fn with_impersonate(mut self, roles: Vec<String>) -> Self {
        self.impersonate_roles = roles;
        self
    }
    /// Set the token kind (defaults to [`TokenKind::Node`]).
    pub fn with_kind(mut self, kind: TokenKind) -> Self {
        self.kind = kind;
        self
    }
    pub fn single_use(mut self, yes: bool) -> Self {
        self.single_use = yes;
        self
    }
    pub fn expires_at(mut self, at: SystemTime) -> Self {
        self.expires_at = Some(at);
        self
    }
    pub fn allowed_node_names(mut self, names: Vec<String>) -> Self {
        self.allowed_node_names = names;
        self
    }
    pub fn allowed_bot_names(mut self, names: Vec<String>) -> Self {
        self.allowed_bot_names = names;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Granted {
    pub roles: Vec<String>,
    pub impersonate_roles: Vec<String>,
    pub bot_name: Option<String>,
    /// The kind of the token that matched, so the caller can enforce that a join path only accepts
    /// its own token kind (Requirement 1.2).
    pub kind: TokenKind,
}
impl Granted {
    pub fn is_safe_relay_grant(&self) -> bool {
        self.kind == TokenKind::Node
            && self.bot_name.is_none()
            && !self.roles.is_empty()
            && self.impersonate_roles.is_empty()
            && self
                .roles
                .iter()
                .all(|role| role == "node" || role == "app")
    }
}

/// Pure join-token validation.  Validation never claims a single-use source.
#[async_trait]
pub trait Validator: Send + Sync {
    async fn prepare(&self, ctx: &JoinCtx) -> Result<PreparedJoin>;
    async fn authorize_recovery(&self, ctx: &JoinCtx, operation: &JoinOperation) -> Result<()>;
}

/// A [`Validator`] over a fixed token list, persisting single-use consumption in a backend.
///
/// When `dynamic` is enabled, a token that matches none of the static entries is then looked up in
/// the backend-backed [`NodeTokenStore`] (admin-minted, per-relay tokens). The static path is
/// unchanged and always tried first, so existing joins behave identically.
pub struct TokenValidator {
    tokens: Vec<AllowedToken>,
    backend: Arc<dyn Backend>,
    dynamic: bool,
}

impl TokenValidator {
    pub fn new(tokens: Vec<AllowedToken>, backend: Arc<dyn Backend>) -> Self {
        TokenValidator {
            tokens,
            backend,
            dynamic: false,
        }
    }

    /// Enable consulting the dynamic [`NodeTokenStore`] for tokens not in the static list.
    pub fn with_dynamic(mut self, on: bool) -> Self {
        self.dynamic = on;
        self
    }

    fn configured_token(&self, secret: &str) -> Result<Option<&AllowedToken>> {
        let mut matched = None;
        for token in &self.tokens {
            let verified = bcrypt::verify(secret, &token.value_hash).map_err(|error| {
                Error::internal(format!("join token hash verification: {error}"))
            })?;
            if verified {
                matched = Some(token);
            }
        }
        Ok(matched)
    }
}

fn token_actor(token: &str) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("join-actor-v1\0{token}").as_bytes(),
    );
    format!("bearer:{}", hex::encode(digest.as_ref()))
}

#[async_trait]
impl Validator for TokenValidator {
    async fn prepare(&self, ctx: &JoinCtx) -> Result<PreparedJoin> {
        ctx.validate()?;
        let matched = self.configured_token(&ctx.token)?;
        let token = match matched {
            Some(t) => {
                let auth = t.authorization.as_ref().ok_or_else(|| {
                    Error::access_denied("join token lacks accepted authorization")
                })?;
                let mut source = Context::new(&SHA256);
                source.update(b"join-source-v1\0");
                source.update(ctx.token.as_bytes());
                if hex::encode(source.finish().as_ref()) != t.source_id {
                    return Err(Error::access_denied("join token source changed"));
                }
                if t.value_hash != auth.value_hash {
                    return Err(Error::access_denied(
                        "join verifier changed after authorization",
                    ));
                }
                if !Arc::ptr_eq(&auth.backend, &self.backend) {
                    return Err(Error::access_denied("join authorization backend mismatch"));
                }
                let now = SystemTime::now();
                if auth.expires_at.is_some_and(|exp| now >= exp) {
                    return Err(Error::access_denied("token_expired"));
                }
                let current_hash = t.grant_hash()?;
                if current_hash != auth.scope_hash {
                    return Err(Error::access_denied(
                        "join grant changed after authorization",
                    ));
                }
                let authority = self.backend.get(&auth.authority_key).await?;
                if authority.revision != auth.authority_revision
                    || authority.revision != auth.receipt_revision
                {
                    return Err(Error::access_denied("join authority revision changed"));
                }
                let (release, stored_hash, descriptor): (ReleaseRef, String, Vec<u8>) =
                    serde_json::from_slice(&authority.value)
                        .map_err(|_| Error::access_denied("invalid join authority"))?;
                let current_descriptor = serde_json::to_vec(&t.descriptor())
                    .map_err(|_| Error::access_denied("invalid join grant"))?;
                if release != auth.release
                    || stored_hash != auth.scope_hash
                    || descriptor != current_descriptor
                {
                    return Err(Error::access_denied("join authority grant mismatch"));
                }
                let receipt = auth.audit.check_release(&auth.release).await?;
                if receipt.scope_hash.as_deref() != Some(auth.scope_hash.as_str())
                    || receipt.committed_revision != auth.receipt_revision
                {
                    return Err(Error::access_denied("join release evidence mismatch"));
                }
                validate_token_target(
                    &ctx.target,
                    t.kind,
                    &t.allowed_node_names,
                    &t.allowed_bot_names,
                )?;
                PreparedJoin::static_source(
                    Granted {
                        roles: t.roles.clone(),
                        impersonate_roles: t.impersonate_roles.clone(),
                        bot_name: matches!(ctx.target, JoinTarget::Bot(_))
                            .then(|| ctx.target.name().to_owned()),
                        kind: t.kind,
                    },
                    ctx,
                    t.single_use,
                    auth.authority_key.clone(),
                    auth.authority_revision.clone(),
                    t.expires_at,
                )
            }
            None if self.dynamic => {
                let (record, revision) = node_tokens::NodeTokenStore::new(self.backend.clone())
                    .inspect(ctx, SystemTime::now())
                    .await?;
                PreparedJoin::dynamic_source(
                    Granted {
                        roles: record.roles,
                        impersonate_roles: record.impersonate_roles,
                        bot_name: matches!(ctx.target, JoinTarget::Bot(_))
                            .then(|| ctx.target.name().to_owned()),
                        kind: record.kind,
                    },
                    ctx.actor(),
                    operation::request_hash(ctx),
                    &ctx.token,
                    !record.multi_use,
                    revision,
                    record.expires_at_unix,
                )?
            }
            None => return Err(Error::access_denied("invalid join token")),
        };
        Ok(token)
    }
    async fn authorize_recovery(&self, ctx: &JoinCtx, operation: &JoinOperation) -> Result<()> {
        if operation.actor() != ctx.actor()
            || operation.request_hash() != operation::request_hash(ctx)
        {
            return Err(Error::access_denied("join operation not authorized"));
        }
        if self.dynamic
            && operation.has_accepted_effect()
            && operation.source_is_single_use()
            && operation.source_authority_key().is_none()
            && self.configured_token(&ctx.token)?.is_none()
        {
            let key = format!("/node_join_tokens/{}", operation.token_hash());
            return match self.backend.get(&key).await {
                Err(Error::NotFound(_)) => Ok(()),
                Err(error) => Err(error),
                Ok(_) => Err(Error::access_denied("consumed join source was replaced")),
            };
        }
        match self.prepare(ctx).await {
            Ok(prepared) => {
                if prepared.token_hash != operation.token_hash()
                    || prepared.granted != *operation.granted()
                {
                    return Err(Error::access_denied("join source changed"));
                }
                let revision_matches = match &prepared.source {
                    operation::Source::Static {
                        authority_key,
                        authority_revision,
                        ..
                    } => {
                        operation.source_authority_key() == Some(authority_key.as_str())
                            && operation.source_revision() == authority_revision.as_str()
                    }
                    operation::Source::Dynamic { revision, .. } => {
                        operation.source_authority_key().is_none()
                            && operation.source_revision() == revision.as_str()
                    }
                };
                if revision_matches {
                    Ok(())
                } else {
                    Err(Error::access_denied("join source changed"))
                }
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;
    use std::time::Duration;
    async fn run(v: &TokenValidator, ctx: JoinCtx) -> Result<Granted> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let prepared = v.prepare(&ctx).await?;
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(v.backend.clone()));
        let store = JoinOperationStore::new(v.backend.clone(), audit)?;
        let id = format!("join-test-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let op = store
            .begin(&id, &ctx, prepared, Duration::from_secs(3600))
            .await?;
        let op = store.consume(&op).await?;
        Ok(op.granted().clone())
    }
    fn secret_safe_operation_id(prefix: &str, secret: &str) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
        format!("{prefix}-{}", hex::encode(digest.as_ref()))
    }

    async fn mint_dynamic(
        backend: Arc<MemoryBackend>,
        secret: &str,
        record: NodeTokenRecord,
    ) -> TestResult {
        let store = NodeTokenStore::new(backend.clone());
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        let event = AuditEvent::new("test.dynamic_token")
            .for_operation(secret_safe_operation_id("test-dynamic", secret), "commit");
        store
            .mint_audited(
                secret,
                record,
                audit,
                AuditIntent::new(event, Vec::new(), None),
                Vec::new(),
            )
            .await?;
        Ok(())
    }

    const COST: u32 = 4; // fast for tests; production uses 12

    fn tok(secret: &str) -> TestResult<AllowedToken> {
        Ok(AllowedToken::from_plaintext(
            secret,
            vec!["node".into()],
            COST,
        )?)
    }

    async fn authorized(
        backend: Arc<dyn Backend>,
        token: AllowedToken,
        operation: &str,
    ) -> TestResult<AllowedToken> {
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        Ok(token.authorize(backend, audit, operation, "test").await?)
    }

    #[tokio::test]
    async fn rebuilt_static_grant_recovers_consumed_operation_after_restart() -> TestResult {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let token = authorized(
            backend.clone(),
            tok("restart-secret")?.single_use(true),
            "startup-a",
        )
        .await?;
        let original_verifier = token.value_hash.clone();
        let validator = TokenValidator::new(vec![token], backend.clone());
        let ctx = JoinCtx {
            token: "restart-secret".into(),
            method: JoinMethod::Token,
            target: JoinTarget::Bot("worker".into()),
        };
        let store = JoinOperationStore::new(backend.clone(), audit.clone())?;
        let operation = store
            .begin(
                "restart-join",
                &ctx,
                validator.prepare(&ctx).await?,
                Duration::from_secs(60),
            )
            .await?;
        let consumed = store.consume(&operation).await?;
        drop(validator);
        let rebuilt = authorized(
            backend.clone(),
            tok("restart-secret")?.single_use(true),
            "startup-b",
        )
        .await?;
        assert_ne!(rebuilt.value_hash, original_verifier);
        let validator = TokenValidator::new(vec![rebuilt], backend.clone());
        let restarted = JoinOperationStore::new(backend, audit)?;
        let recovered = restarted
            .lookup("restart-join", &ctx)
            .await?
            .ok_or_else(|| Error::internal("missing restarted join operation"))?;
        validator.authorize_recovery(&ctx, &recovered).await?;
        let replay = restarted.consume(&recovered).await?;
        assert_eq!(replay.instance_id(), consumed.instance_id());
        assert_eq!(replay.expires(), consumed.expires());
        assert!(restarted
            .begin(
                "different-join",
                &ctx,
                validator.prepare(&ctx).await?,
                Duration::from_secs(60),
            )
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn changed_and_removed_static_configuration_fences_old_validator() -> TestResult {
        let backend = MemoryBackend::new();
        let original = authorized(backend.clone(), tok("configured")?, "config-a").await?;
        let old = TokenValidator::new(vec![original], backend.clone());
        let ctx = JoinCtx {
            token: "configured".into(),
            method: JoinMethod::Token,
            target: JoinTarget::Node("node".into()),
        };
        old.prepare(&ctx).await?;
        let changed = authorized(
            backend.clone(),
            tok("configured")?.with_impersonate(vec!["restricted".into()]),
            "config-b",
        )
        .await?;
        assert!(old.prepare(&ctx).await.is_err());
        let current = TokenValidator::new(vec![changed], backend.clone());
        current.prepare(&ctx).await?;
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        AllowedToken::retain_authorities(&[], backend, audit, "config-removed", "test").await?;
        assert!(current.prepare(&ctx).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn substituted_bcrypt_verifier_cannot_rebind_stable_source() -> TestResult {
        let backend = MemoryBackend::new();
        let mut token = tok("original")?;
        token.value_hash = tok("substituted")?.value_hash;
        let token = authorized(backend.clone(), token, "substituted-config").await?;
        let validator = TokenValidator::new(vec![token], backend);
        let ctx = JoinCtx {
            token: "substituted".into(),
            method: JoinMethod::Token,
            target: JoinTarget::Node("node".into()),
        };
        assert!(matches!(
            validator.prepare(&ctx).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn valid_token_grants_roles() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(
            vec![authorized(backend.clone(), tok("s3cret")?, "test-valid").await?],
            backend,
        );
        let g = run(
            &v,
            JoinCtx {
                token: "s3cret".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await?;
        assert_eq!(g.roles, vec!["node"]);
        Ok(())
    }

    #[tokio::test]
    async fn wrong_token_is_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(
            vec![authorized(backend.clone(), tok("right")?, "test-wrong").await?],
            backend,
        );
        let result = run(
            &v,
            JoinCtx {
                token: "wrong".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn expired_token_is_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let token = tok("s")?.expires_at(SystemTime::now() - Duration::from_secs(1));
        let v = TokenValidator::new(vec![token], backend);
        let result = run(
            &v,
            JoinCtx {
                token: "s".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: join token lacks accepted authorization")
        );
        Ok(())
    }

    #[tokio::test]
    async fn node_name_allowlist_enforced() -> TestResult {
        let backend = MemoryBackend::new();
        let token = authorized(
            backend.clone(),
            tok("s")?.allowed_node_names(vec!["node-1".into()]),
            "test-node",
        )
        .await?;
        let v = TokenValidator::new(vec![token], backend);
        assert!(run(
            &v,
            JoinCtx {
                token: "s".into(),
                target: JoinTarget::Node("node-1".into()),
                method: JoinMethod::Token,
            }
        )
        .await
        .is_ok());
        let result = run(
            &v,
            JoinCtx {
                token: "s".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node-2".into()),
            },
        )
        .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn single_use_token_rejected_on_reuse() -> TestResult {
        let backend = MemoryBackend::new();
        let token = authorized(backend.clone(), tok("once")?.single_use(true), "test-once").await?;
        let v = TokenValidator::new(vec![token], backend);
        assert!(run(
            &v,
            JoinCtx {
                token: "once".into(),
                target: JoinTarget::Node("node".into()),
                method: JoinMethod::Token,
            }
        )
        .await
        .is_ok());
        let result = run(
            &v,
            JoinCtx {
                token: "once".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: token_already_used")
        );
        Ok(())
    }

    #[tokio::test]
    async fn single_use_survives_validator_restart() -> TestResult {
        // The consumed marker lives in the backend, so a fresh validator (simulating a process
        // restart over the same backend) still rejects the reused token.
        let backend = MemoryBackend::new();
        let v1 = TokenValidator::new(
            vec![
                authorized(
                    backend.clone(),
                    tok("once")?.single_use(true),
                    "test-restart-1",
                )
                .await?,
            ],
            backend.clone(),
        );
        run(
            &v1,
            JoinCtx {
                token: "once".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await?;

        let v2 = TokenValidator::new(
            vec![
                authorized(
                    backend.clone(),
                    tok("once")?.single_use(true),
                    "test-restart-2",
                )
                .await?,
            ],
            backend,
        );
        let result = run(
            &v2,
            JoinCtx {
                token: "once".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: token_already_used")
        );
        Ok(())
    }

    #[tokio::test]
    async fn token_kind_defaults_to_node_and_propagates() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(
            vec![authorized(backend.clone(), tok("n")?, "test-kind").await?],
            backend,
        );
        let g = run(
            &v,
            JoinCtx {
                token: "n".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await?;
        assert_eq!(g.kind, TokenKind::Node, "default token kind is Node");
        Ok(())
    }

    #[tokio::test]
    async fn trusted_cluster_token_kind_propagates() -> TestResult {
        let backend = MemoryBackend::new();
        let token = authorized(
            backend.clone(),
            AllowedToken::from_plaintext("tc", vec![], COST)?
                .with_kind(TokenKind::TrustedCluster)
                .single_use(true),
            "test-trusted",
        )
        .await?;
        let v = TokenValidator::new(vec![token], backend);
        let g = run(
            &v,
            JoinCtx {
                token: "tc".into(),
                method: JoinMethod::Token,
                target: JoinTarget::TrustedCluster("leaf".into()),
            },
        )
        .await?;
        assert_eq!(
            g.kind,
            TokenKind::TrustedCluster,
            "trusted-cluster token surfaces its kind so the handler can gate on it"
        );
        Ok(())
    }

    #[tokio::test]
    async fn impersonate_roles_are_returned() -> TestResult {
        let backend = MemoryBackend::new();
        let token = authorized(
            backend.clone(),
            AllowedToken::from_plaintext("b", vec!["bot".into()], COST)?
                .with_impersonate(vec!["viewer".into()]),
            "test-impersonate",
        )
        .await?;
        let v = TokenValidator::new(vec![token], backend);
        let g = run(
            &v,
            JoinCtx {
                token: "b".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Bot("bot-1".into()),
            },
        )
        .await?;
        assert_eq!(g.impersonate_roles, vec!["viewer"]);
        assert_eq!(g.bot_name.as_deref(), Some("bot-1"));
        Ok(())
    }

    fn node_rec(roles: &[&str]) -> NodeTokenRecord {
        NodeTokenRecord {
            roles: roles.iter().map(|s| s.to_string()).collect(),
            impersonate_roles: Vec::new(),
            allowed_node_names: Vec::new(),
            allowed_bot_names: Vec::new(),
            kind: TokenKind::Node,
            expires_at_unix: None,
            multi_use: false,
            audit_operation_id: None,
            audit_phase: None,
        }
    }

    #[tokio::test]
    async fn dynamic_token_validates_and_grants_roles() -> TestResult {
        let backend = MemoryBackend::new();
        // No static tokens; the token lives only in the dynamic store.
        mint_dynamic(
            backend.clone(),
            "dyn-secret",
            node_rec(&["node", "app", "proxy"]),
        )
        .await?;
        let v = TokenValidator::new(Vec::new(), backend).with_dynamic(true);
        let g = run(
            &v,
            JoinCtx {
                token: "dyn-secret".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("relay-1".into()),
            },
        )
        .await?;
        assert_eq!(g.roles, vec!["node", "app", "proxy"]);
        assert_eq!(g.kind, TokenKind::Node);
        Ok(())
    }

    #[tokio::test]
    async fn dynamic_token_node_name_allowlist_enforced() -> TestResult {
        let backend = MemoryBackend::new();
        let mut r = node_rec(&["node"]);
        r.allowed_node_names = vec!["relay-1".into()];
        mint_dynamic(backend.clone(), "bound", r).await?;
        let v = TokenValidator::new(Vec::new(), backend).with_dynamic(true);
        let result = run(
            &v,
            JoinCtx {
                token: "bound".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("relay-2".into()),
            },
        )
        .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn dynamic_disabled_does_not_consult_store() -> TestResult {
        let backend = MemoryBackend::new();
        mint_dynamic(backend.clone(), "dyn-secret", node_rec(&["node"])).await?;
        // dynamic defaults to false → the dynamic token must NOT validate.
        let v = TokenValidator::new(Vec::new(), backend);
        let result = run(
            &v,
            JoinCtx {
                token: "dyn-secret".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: invalid join token")
        );
        Ok(())
    }

    #[tokio::test]
    async fn static_token_still_wins_when_dynamic_enabled() -> TestResult {
        let backend = MemoryBackend::new();
        let token = authorized(backend.clone(), tok("static-secret")?, "test-static-wins").await?;
        let v = TokenValidator::new(vec![token], backend).with_dynamic(true);
        let g = run(
            &v,
            JoinCtx {
                token: "static-secret".into(),
                method: JoinMethod::Token,
                target: JoinTarget::Node("node".into()),
            },
        )
        .await?;
        assert_eq!(g.roles, vec!["node"]);
        Ok(())
    }
}
