//! Kubernetes ServiceAccount JWT delegated join (specs/kubernetes-serviceaccount-join; REQ-153..168).
//!
//! A pod's projected ServiceAccount token is an OIDC-shaped JWT signed by the cluster. This module
//! verifies it **offline** against a configured static JWKS — signature, issuer, audience, expiry —
//! then binds the grant to an allowlist of `namespace:serviceaccount` subjects. Two properties matter:
//!
//! - No secret is distributed: the joiner proves its identity cryptographically, and the auth server
//!   makes no network call at join time (no TokenReview, no live discovery).
//! - The accepted signature algorithm is pinned to the **JWK's key type**, never the token header, so
//!   a token whose header selects `HS*` (or any other algorithm) can never be honored — closing the
//!   classic JWKS algorithm-confusion vector (REQ-168).

use crate::{Granted, TokenKind};
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SA_PREFIX: &str = "system:serviceaccount:";
const AUTHORITY_KEY: &str = "/join_tokens/authority/kubernetes";

const BOT_PROFILE_PREFIX: &str = "/workload_identity/k8s_profiles/";
pub const K8S_BOT_JOIN_AUDIENCE: &str = "pathwarden-workload-enroll-v1";
pub const K8S_BOT_ISSUE_AUDIENCE: &str = "pathwarden-workload-issue-v1";

/// Exact Kubernetes identity pinned for one bot profile. This is deliberately disjoint from
/// [`K8sJoinToken`]: relay audiences and relay bindings are never accepted here.
#[derive(Clone)]
pub struct K8sBotProfile {
    pub name: String,
    pub revision: String,
    pub issuer: String,
    pub jwks: JwkSet,
    pub namespace: String,
    pub service_account: String,
    pub service_account_uid: String,
    pub max_freshness: Duration,
    bot_name: String,
    role: String,
    authority: Option<(Arc<dyn Backend>, Arc<dyn Log>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedK8sProof {
    issuer: String,
    audience: String,
    namespace: String,
    service_account: String,
    service_account_uid: String,
    expires_at: SystemTime,
    pod_uid: String,
    issued_at: SystemTime,
    fingerprint: String,
}

impl VerifiedK8sProof {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn audience(&self) -> &str {
        &self.audience
    }
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    pub fn service_account(&self) -> &str {
        &self.service_account
    }
    pub fn service_account_uid(&self) -> &str {
        &self.service_account_uid
    }
    pub fn pod_uid(&self) -> &str {
        &self.pod_uid
    }
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
    pub fn issued_at(&self) -> SystemTime {
        self.issued_at
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct BotAuthorityRecord {
    fingerprint: String,
    revision: String,
    enabled: bool,
    release: ReleaseRef,
}

fn profile_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && value != "."
        && value != ".."
}

impl K8sBotProfile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        revision: impl Into<String>,
        issuer: impl Into<String>,
        jwks: JwkSet,
        namespace: impl Into<String>,
        service_account: impl Into<String>,
        service_account_uid: impl Into<String>,
        max_freshness: Duration,
    ) -> Result<Self> {
        let profile = Self {
            name: name.into(),
            revision: revision.into(),
            issuer: issuer.into(),
            jwks,
            namespace: namespace.into(),
            service_account: service_account.into(),
            service_account_uid: service_account_uid.into(),
            max_freshness,
            bot_name: String::new(),
            role: String::new(),
            authority: None,
        };
        profile.validate_config()?;
        Ok(profile)
    }

    pub fn with_bot(mut self, bot_name: impl Into<String>, role: impl Into<String>) -> Self {
        self.bot_name = bot_name.into();
        self.role = role.into();
        self
    }

    pub fn bot_name(&self) -> &str {
        &self.bot_name
    }
    pub fn role(&self) -> &str {
        &self.role
    }
    #[allow(clippy::too_many_arguments)]
    pub fn from_jwks_json(
        name: impl Into<String>,
        revision: impl Into<String>,
        issuer: impl Into<String>,
        jwks_json: &str,
        namespace: impl Into<String>,
        service_account: impl Into<String>,
        service_account_uid: impl Into<String>,
        max_freshness: Duration,
    ) -> Result<Self> {
        let jwks = serde_json::from_str(jwks_json)
            .map_err(|e| Error::bad_parameter(format!("workload profile JWKS: {e}")))?;
        Self::new(
            name,
            revision,
            issuer,
            jwks,
            namespace,
            service_account,
            service_account_uid,
            max_freshness,
        )
    }

    fn validate_config(&self) -> Result<()> {
        if [
            self.name.as_str(),
            self.revision.as_str(),
            self.issuer.as_str(),
            self.namespace.as_str(),
            self.service_account.as_str(),
            self.service_account_uid.as_str(),
        ]
        .iter()
        .any(|v| v.trim().is_empty())
            || !profile_component(&self.name)
            || self.max_freshness.is_zero()
        {
            return Err(Error::bad_parameter("invalid Kubernetes workload profile"));
        }
        let _ = self.revision_number()?;
        Ok(())
    }

    fn revision_number(&self) -> Result<u64> {
        self.revision
            .parse::<u64>()
            .map_err(|_| Error::bad_parameter("workload profile revision must be numeric"))
    }
    fn key(&self) -> String {
        format!("{BOT_PROFILE_PREFIX}{}", self.name)
    }

    fn fingerprint(&self) -> Result<String> {
        let bytes = serde_json::to_vec(&(
            &self.name,
            &self.revision,
            &self.issuer,
            &self.jwks,
            &self.namespace,
            &self.service_account,
            &self.service_account_uid,
            self.max_freshness.as_secs(),
            &self.bot_name,
            &self.role,
            K8S_BOT_JOIN_AUDIENCE,
            K8S_BOT_ISSUE_AUDIENCE,
        ))
        .map_err(|_| Error::internal("workload profile fingerprint"))?;
        Ok(hex::encode(ring::digest::digest(&SHA256, &bytes).as_ref()))
    }

    /// Persist the exact profile revision and require an audit receipt before accepting proofs.
    pub async fn bind(
        mut self,
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        operation_id: &str,
        actor: &str,
    ) -> Result<Self> {
        self.validate_config()?;
        if !profile_component(&self.bot_name) || !profile_component(&self.role) {
            return Err(Error::bad_parameter(
                "workload profile bot and role are required",
            ));
        }
        if operation_id.is_empty() || actor.is_empty() || !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied(
                "workload profile authorization is invalid",
            ));
        }
        let fingerprint = self.fingerprint()?;
        let key = self.key();
        let prior = match backend.get(&key).await {
            Ok(item) => Some(item),
            Err(Error::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        let prior_revision = if let Some(item) = &prior {
            let record: BotAuthorityRecord = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid workload profile authority"))?;
            let receipt = audit.check_release(&record.release).await?;
            if receipt.committed_revision != item.revision {
                return Err(Error::access_denied("unaccepted workload profile revision"));
            }
            if record.enabled
                && record.fingerprint == fingerprint
                && record.revision == self.revision
            {
                self.authority = Some((backend, audit));
                return Ok(self);
            }
            if !record.enabled && record.revision == self.revision {
                return Err(Error::access_denied(
                    "workload profile is disabled; re-enroll with a new revision",
                ));
            }
            let prior_number = record
                .revision
                .parse::<u64>()
                .map_err(|_| Error::access_denied("invalid workload profile revision"))?;
            if self.revision_number()? <= prior_number {
                return Err(Error::access_denied(
                    "workload profile revision must increase",
                ));
            }
            Some(item.revision.clone())
        } else {
            None
        };
        let release = ReleaseRef {
            operation_id: operation_id.into(),
            phase: "workload-profile".into(),
        };
        let value = serde_json::to_vec(&BotAuthorityRecord {
            fingerprint,
            revision: self.revision.clone(),
            enabled: true,
            release: release.clone(),
        })
        .map_err(|_| Error::internal("workload profile encode"))?;
        let result = audit
            .commit(
                AuditIntent::new(
                    AuditEvent::new("workload.profile.enabled")
                        .for_operation(operation_id, "workload-profile")
                        .with("actor", actor)
                        .with("profile", &self.name),
                    vec![],
                    None,
                ),
                Batch {
                    operation_id: operation_id.into(),
                    checks: vec![prior_revision.map_or(
                        Condition::Absent { key: key.clone() },
                        |revision| Condition::Revision {
                            key: key.clone(),
                            revision,
                        },
                    )],
                    writes: vec![Mutation::Put(Item::new(&key, value))],
                },
            )
            .await;
        match result {
            Ok(_) | Err(Error::AlreadyExists(_)) => {}
            Err(error) => return Err(error),
        }
        self.authority = Some((backend, audit));
        self.authority_condition().await?;
        Ok(self)
    }

    /// Durable tombstone disable; unlike deletion this prevents a stale replica re-enabling it.
    pub async fn disable(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        name: &str,
        operation_id: &str,
        actor: &str,
    ) -> Result<()> {
        Self::disable_if_revision(backend, audit, name, None, operation_id, actor).await
    }

    pub async fn disable_if_revision(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        name: &str,
        expected_revision: Option<&str>,
        operation_id: &str,
        actor: &str,
    ) -> Result<()> {
        if !profile_component(name)
            || operation_id.is_empty()
            || actor.is_empty()
            || !audit.is_bound_to(backend.as_ref())
        {
            return Err(Error::access_denied(
                "workload profile disable authorization is invalid",
            ));
        }
        let key = format!("{BOT_PROFILE_PREFIX}{name}");
        let item = backend.get(&key).await?;
        let mut record: BotAuthorityRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid workload profile authority"))?;
        if expected_revision.is_some_and(|expected| expected != record.revision) {
            return Err(Error::access_denied("workload profile revision changed"));
        }
        if audit
            .check_release(&record.release)
            .await?
            .committed_revision
            != item.revision
        {
            return Err(Error::access_denied("unaccepted workload profile revision"));
        }
        if !record.enabled {
            return Ok(());
        }
        record.release = ReleaseRef {
            operation_id: operation_id.into(),
            phase: "workload-profile".into(),
        };
        record.enabled = false;
        let value =
            serde_json::to_vec(&record).map_err(|_| Error::internal("workload profile disable"))?;
        audit
            .commit(
                AuditIntent::new(
                    AuditEvent::new("workload.profile.disabled")
                        .for_operation(operation_id, "workload-profile")
                        .with("actor", actor)
                        .with("profile", name),
                    vec![],
                    None,
                ),
                Batch {
                    operation_id: operation_id.into(),
                    checks: vec![Condition::Revision {
                        key: key.clone(),
                        revision: item.revision.clone(),
                    }],
                    writes: vec![Mutation::Put(Item::new(&key, value))],
                },
            )
            .await?;
        Ok(())
    }

    fn authority_enabled(&self) -> bool {
        self.authority.is_some()
    }

    /// Verify the fresh, signed enrollment projection. Pod and ServiceAccount UIDs are mandatory.
    pub fn verify_enrollment(&self, jwt: &str, now: SystemTime) -> Result<VerifiedK8sProof> {
        self.verify(jwt, K8S_BOT_JOIN_AUDIENCE, now)
    }

    /// Verify the distinct issue projection; relay tokens can never enter this method.
    pub fn verify_issue(&self, jwt: &str, now: SystemTime) -> Result<VerifiedK8sProof> {
        self.verify(jwt, K8S_BOT_ISSUE_AUDIENCE, now)
    }

    /// Re-read the durable authority before accepting a proof. Callers on every Auth replica use
    /// this variant for enrollment and issue admission; the synchronous verifier is only parsing.
    pub async fn verify_enrollment_live(
        &self,
        jwt: &str,
        now: SystemTime,
    ) -> Result<VerifiedK8sProof> {
        self.authority_condition().await?;
        self.verify_enrollment(jwt, now)
    }

    pub async fn verify_issue_live(&self, jwt: &str, now: SystemTime) -> Result<VerifiedK8sProof> {
        self.authority_condition().await?;
        self.verify_issue(jwt, now)
    }

    pub async fn authority_condition(&self) -> Result<Condition> {
        let (backend, audit) = self
            .authority
            .as_ref()
            .ok_or_else(|| Error::access_denied("workload profile disabled"))?;
        let item = backend.get(&self.key()).await?;
        let record: BotAuthorityRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid workload profile authority"))?;
        let receipt = audit.check_release(&record.release).await?;
        if !record.enabled
            || record.revision != self.revision
            || record.fingerprint != self.fingerprint()?
            || receipt.committed_revision != item.revision
        {
            return Err(Error::access_denied("workload profile authority changed"));
        }
        Ok(Condition::Revision {
            key: item.key,
            revision: item.revision,
        })
    }

    fn verify(
        &self,
        jwt: &str,
        expected_audience: &str,
        now: SystemTime,
    ) -> Result<VerifiedK8sProof> {
        if !self.authority_enabled() {
            return Err(Error::access_denied("workload profile disabled"));
        }
        let header =
            decode_header(jwt).map_err(|_| Error::access_denied("workload proof invalid"))?;
        let kid = header
            .kid
            .ok_or_else(|| Error::access_denied("workload proof invalid"))?;
        let jwk = self
            .jwks
            .find(&kid)
            .ok_or_else(|| Error::access_denied("workload proof invalid"))?;
        let alg = algorithm_for_jwk(jwk)?;
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|_| Error::access_denied("workload proof invalid"))?;
        let mut validation = Validation::new(alg);
        validation.algorithms = vec![alg];
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[expected_audience]);
        let claims = decode::<serde_json::Value>(jwt, &key, &validation)
            .map_err(|_| Error::access_denied("workload proof invalid"))?
            .claims;
        let exact_audience = match claims.get("aud") {
            Some(serde_json::Value::String(audience)) => audience == expected_audience,
            Some(serde_json::Value::Array(audiences)) => {
                audiences.len() == 1
                    && audiences.first().and_then(|audience| audience.as_str())
                        == Some(expected_audience)
            }
            _ => false,
        };
        if claims.get("iss").and_then(|v| v.as_str()) != Some(self.issuer.as_str())
            || !exact_audience
        {
            return Err(Error::access_denied(
                "workload proof issuer or audience mismatch",
            ));
        }
        let exp = claims
            .get("exp")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::access_denied("workload proof expiry missing"))?;
        let iat = claims
            .get("iat")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::access_denied("workload proof freshness missing"))?;
        let nbf = claims
            .get("nbf")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::access_denied("workload proof not-before missing"))?;
        let expires_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(exp))
            .ok_or_else(|| Error::access_denied("workload proof expiry invalid"))?;
        let issued = UNIX_EPOCH
            .checked_add(Duration::from_secs(iat))
            .ok_or_else(|| Error::access_denied("workload proof issued-at invalid"))?;
        let not_before = UNIX_EPOCH
            .checked_add(Duration::from_secs(nbf))
            .ok_or_else(|| Error::access_denied("workload proof not-before invalid"))?;
        if now >= expires_at
            || now < issued
            || now < not_before
            || now.duration_since(issued).unwrap_or(Duration::MAX) > self.max_freshness
        {
            return Err(Error::access_denied("workload proof stale"));
        }
        let k = claims
            .get("kubernetes.io")
            .and_then(|v| v.as_object())
            .ok_or_else(|| Error::access_denied("workload Kubernetes binding missing"))?;
        let namespace = k
            .get("namespace")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::access_denied("workload namespace missing"))?;
        let sa = k
            .get("serviceaccount")
            .and_then(|v| v.as_object())
            .ok_or_else(|| Error::access_denied("workload service account missing"))?;
        let service_account = sa
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::access_denied("workload service account missing"))?;
        let service_account_uid = sa
            .get("uid")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::access_denied("workload service account UID missing"))?;
        let pod_uid = k
            .get("pod")
            .and_then(|v| v.get("uid"))
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::access_denied("workload pod UID missing"))?;
        let expected_sub = format!("system:serviceaccount:{namespace}:{service_account}");
        if claims.get("sub").and_then(|v| v.as_str()) != Some(expected_sub.as_str()) {
            return Err(Error::access_denied(
                "workload service account subject mismatch",
            ));
        }
        if namespace != self.namespace
            || service_account != self.service_account
            || service_account_uid != self.service_account_uid
        {
            return Err(Error::access_denied(
                "workload service account binding mismatch",
            ));
        }
        let expires_at = if expected_audience == K8S_BOT_ISSUE_AUDIENCE {
            expires_at.min(
                issued
                    .checked_add(self.max_freshness)
                    .ok_or_else(|| Error::access_denied("workload proof freshness invalid"))?,
            )
        } else {
            expires_at
        };
        Ok(VerifiedK8sProof {
            issuer: self.issuer.clone(),
            audience: expected_audience.into(),
            namespace: namespace.into(),
            service_account: service_account.into(),
            service_account_uid: service_account_uid.into(),
            pod_uid: pod_uid.into(),
            expires_at,
            issued_at: issued,
            fingerprint: digest(jwt),
        })
    }
}

/// Operator configuration for Kubernetes delegated joins. Private fields deliberately keep the
/// verification material out of serialized authority records.
#[derive(Clone)]
pub struct K8sJoinToken {
    issuer: String,
    audiences: Vec<String>,
    jwks: JwkSet,
    allowed_subjects: Vec<String>,
    roles: Vec<String>,
    impersonate_roles: Vec<String>,
    /// Explicit one-to-one binding for relay node names. Targets absent here
    /// are bound to their canonical `namespace:serviceaccount` subject.
    relay_bindings: BTreeMap<String, String>,
    binding: Option<K8sBinding>,
    authority: Option<(Arc<dyn Backend>, Arc<dyn Log>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct K8sBinding {
    authority_revision: String,
    release: ReleaseRef,
    fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorityRecord {
    fingerprint: String,
    release: ReleaseRef,
}
pub struct K8sGrant {
    granted: Granted,
    subject: String,
    expires: SystemTime,
    token_digest: String,
    target: String,
    binding: Option<K8sBinding>,
}

impl K8sGrant {
    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub fn expires(&self) -> SystemTime {
        self.expires
    }
    pub fn into_prepared(self, ctx: &crate::JoinCtx) -> Result<crate::PreparedJoin> {
        ctx.validate()?;
        if ctx.method != crate::JoinMethod::Kubernetes {
            return Err(Error::access_denied(
                "k8s proof requires service account target",
            ));
        }
        let target = if let crate::JoinTarget::KubernetesServiceAccount(name) = &ctx.target {
            name
        } else {
            return Err(Error::access_denied("k8s proof requires service account target"));
        };
        if target != &self.target {
            return Err(Error::access_denied("k8s target binding mismatch"));
        }
        let binding = self
            .binding
            .ok_or_else(|| Error::access_denied("k8s proof is not bound"))?;
        if digest(&ctx.token) != self.token_digest {
            return Err(Error::access_denied("k8s proof token mismatch"));
        }
        let mut prepared = crate::PreparedJoin::static_source(
            self.granted,
            ctx,
            false,
            AUTHORITY_KEY.to_string(),
            binding.authority_revision,
            Some(self.expires),
        );
        prepared.delegated_subject = Some(self.subject);
        Ok(prepared)
    }
}

impl K8sJoinToken {
    pub fn new(
        issuer: impl Into<String>,
        audiences: Vec<String>,
        jwks: JwkSet,
        allowed_subjects: Vec<String>,
        roles: Vec<String>,
    ) -> Self {
        K8sJoinToken {
            issuer: issuer.into(),
            audiences,
            jwks,
            allowed_subjects,
            roles,
            impersonate_roles: Vec::new(),
            relay_bindings: BTreeMap::new(),
            binding: None,
            authority: None,
        }
    }

    pub fn from_jwks_json(
        issuer: impl Into<String>,
        audiences: Vec<String>,
        jwks_json: &str,
        allowed_subjects: Vec<String>,
        roles: Vec<String>,
    ) -> Result<Self> {
        let jwks = serde_json::from_str(jwks_json)
            .map_err(|e| Error::bad_parameter(format!("k8s join JWKS: {e}")))?;
        Ok(Self::new(issuer, audiences, jwks, allowed_subjects, roles))
    }
    /// Bind canonical ServiceAccount subjects to reviewed registered relay names.
    pub fn with_relay_bindings(mut self, bindings: BTreeMap<String, String>) -> Self {
        self.relay_bindings = bindings;
        self
    }
    pub fn is_relay_bound_subject(&self, subject: &str) -> bool {
        self.relay_bindings.contains_key(subject)
    }

    pub fn with_impersonate(mut self, roles: Vec<String>) -> Self {
        self.impersonate_roles = roles;
        self
    }

    fn fingerprint(&self) -> Result<String> {
        let mut targets = BTreeSet::new();
        for target in self.relay_bindings.values() {
            if !targets.insert(target) {
                return Err(Error::bad_parameter("duplicate Kubernetes relay target binding"));
            }
        }
        let bytes = serde_json::to_vec(&(
            &self.issuer,
            &self.audiences,
            &self.jwks,
            &self.allowed_subjects,
            &self.roles,
            &self.impersonate_roles,
            &self.relay_bindings,
        ))
        .map_err(|_| Error::internal("k8s authority fingerprint"))?;
        Ok(hex::encode(ring::digest::digest(&SHA256, &bytes).as_ref()))
    }

    /// Atomically bind this configuration to the canonical mutable authority record.
    pub async fn bind(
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
            return Err(Error::bad_parameter("k8s authorization identity is empty"));
        }
        let fingerprint = self.fingerprint()?;
        let existing = backend.get(AUTHORITY_KEY).await;
        let (revision, release) = match existing {
            Ok(item) => {
                let record: AuthorityRecord = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid k8s authority"))?;
                let receipt = audit.check_release(&record.release).await?;
                if record.fingerprint == fingerprint && receipt.committed_revision == item.revision
                {
                    (item.revision, record.release)
                } else {
                    self.replace_authority(
                        &backend,
                        &audit,
                        operation_id,
                        actor,
                        &fingerprint,
                        Some(item.revision),
                    )
                    .await?
                }
            }
            Err(Error::NotFound(_)) => {
                self.replace_authority(&backend, &audit, operation_id, actor, &fingerprint, None)
                    .await?
            }
            Err(e) => return Err(e),
        };
        self.binding = Some(K8sBinding {
            authority_revision: revision,
            release,
            fingerprint,
        });
        self.authority = Some((backend, audit));
        Ok(self)
    }

    pub async fn authorize_recovery(
        &self,
        ctx: &crate::JoinCtx,
        operation: &crate::JoinOperation,
    ) -> Result<()> {
        ctx.validate()?;
        if ctx.method != crate::JoinMethod::Kubernetes
            || !matches!(ctx.target, crate::JoinTarget::KubernetesServiceAccount(_))
        {
            return Err(Error::access_denied(
                "k8s recovery requires service account target",
            ));
        }
        let grant = self.validate(&ctx.token, SystemTime::now())?;
        let requested_target = match &ctx.target {
            crate::JoinTarget::KubernetesServiceAccount(target) => target,
            _ => return Err(Error::access_denied("k8s recovery requires service account target")),
        };
        if grant.target.as_str() != requested_target.as_str() {
            return Err(Error::access_denied("k8s target binding mismatch"));
        }
        let binding = grant
            .binding
            .as_ref()
            .ok_or_else(|| Error::access_denied("k8s proof is not bound"))?;
        let (backend, audit) = self
            .authority
            .as_ref()
            .ok_or_else(|| Error::access_denied("k8s authority is not bound"))?;
        let item = backend.get(AUTHORITY_KEY).await?;
        let receipt = audit.check_release(&binding.release).await?;
        if item.revision != binding.authority_revision
            || receipt.committed_revision != item.revision
            || operation.source_authority_key() != Some(AUTHORITY_KEY)
            || operation.source_revision() != binding.authority_revision
            || operation.actor() != ctx.actor()
            || operation.request_hash() != super::operation::request_hash(ctx)
            || grant.expires() < operation.expires()
            || Some(grant.subject()) != operation.delegated_subject()
            || &grant.granted != operation.granted()
        {
            return Err(Error::access_denied(
                "Kubernetes join authorization changed",
            ));
        }
        Ok(())
    }

    async fn replace_authority(
        &self,
        backend: &Arc<dyn Backend>,
        audit: &Arc<dyn Log>,
        operation_id: &str,
        actor: &str,
        fingerprint: &str,
        prior: Option<String>,
    ) -> Result<(String, ReleaseRef)> {
        let release = ReleaseRef {
            operation_id: operation_id.into(),
            phase: "startup-authorization".into(),
        };
        let record = AuthorityRecord {
            fingerprint: fingerprint.to_owned(),
            release: release.clone(),
        };
        let value =
            serde_json::to_vec(&record).map_err(|_| Error::internal("k8s authority encode"))?;
        let check = prior.as_ref().map_or(
            Condition::Absent {
                key: AUTHORITY_KEY.into(),
            },
            |revision| Condition::Revision {
                key: AUTHORITY_KEY.into(),
                revision: revision.clone(),
            },
        );
        let event = AuditEvent::new("k8s.join.startup_authorized")
            .for_operation(operation_id, "startup-authorization")
            .with("actor", actor)
            .with("authority_key", AUTHORITY_KEY)
            .with("fingerprint", fingerprint);
        let receipt = audit
            .commit(
                AuditIntent::new(event, vec![], None),
                Batch {
                    operation_id: operation_id.into(),
                    checks: vec![check],
                    writes: vec![Mutation::Put(Item::new(AUTHORITY_KEY, value))],
                },
            )
            .await?;
        let item = backend.get(AUTHORITY_KEY).await?;
        if item.revision != receipt.committed_revision {
            return Err(Error::access_denied("k8s authority revision mismatch"));
        }
        let verified = audit.check_release(&release).await?;
        if verified.committed_revision != item.revision {
            return Err(Error::access_denied("k8s authority release mismatch"));
        }
        Ok((item.revision, release))
    }

    /// Disable Kubernetes joins while retaining no usable authority record.
    pub async fn disable(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        operation_id: &str,
        actor: &str,
    ) -> Result<()> {
        if operation_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("k8s authorization identity is empty"));
        }
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied("join audit is not bound to backend"));
        }
        let item = match backend.get(AUTHORITY_KEY).await {
            Ok(i) => i,
            Err(Error::NotFound(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        let event = AuditEvent::new("k8s.join.startup_disabled")
            .for_operation(operation_id, "startup-authorization")
            .with("actor", actor)
            .with("authority_key", AUTHORITY_KEY);
        audit
            .commit(
                AuditIntent::new(event, vec![], None),
                Batch {
                    operation_id: operation_id.into(),
                    checks: vec![Condition::Revision {
                        key: AUTHORITY_KEY.into(),
                        revision: item.revision.clone(),
                    }],
                    writes: vec![Mutation::Delete {
                        key: AUTHORITY_KEY.into(),
                        expected_revision: Some(item.revision),
                    }],
                },
            )
            .await?;
        Ok(())
    }

    pub fn validate(&self, jwt: &str, now: SystemTime) -> Result<K8sGrant> {
        if self
            .audiences
            .iter()
            .any(|audience| audience == K8S_BOT_JOIN_AUDIENCE || audience == K8S_BOT_ISSUE_AUDIENCE)
        {
            return Err(Error::access_denied(
                "workload audience is not valid for relay joins",
            ));
        }
        let header = decode_header(jwt).map_err(|_| Error::access_denied("k8s_jwt_invalid"))?;
        let kid = header
            .kid
            .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;
        let jwk = self
            .jwks
            .find(&kid)
            .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;
        let alg = algorithm_for_jwk(jwk)?;
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|e| Error::internal(format!("k8s jwk decoding key: {e}")))?;
        if self.issuer.trim().is_empty() || self.audiences.is_empty() {
            return Err(Error::access_denied("k8s_jwt_invalid"));
        }
        let mut validation = Validation::new(alg);
        validation.algorithms = vec![alg];
        // Enrollment uses the caller's authoritative clock and never extends JWT expiry by leeway.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&self.audiences);
        let data = decode::<serde_json::Value>(jwt, &key, &validation)
            .map_err(|_| Error::access_denied("k8s_jwt_invalid"))?;
        let claims = &data.claims;
        if claims.get("iss").and_then(|v| v.as_str()) != Some(self.issuer.as_str()) {
            return Err(Error::access_denied("k8s_jwt_invalid"));
        }
        let has_audience = match claims.get("aud") {
            Some(serde_json::Value::String(aud)) => self.audiences.iter().any(|expected| expected == aud),
            Some(serde_json::Value::Array(auds)) => auds.iter().any(|aud| {
                aud.as_str().is_some_and(|aud| self.audiences.iter().any(|expected| expected == aud))
            }),
            _ => false,
        };
        if !has_audience {
            return Err(Error::access_denied("k8s_jwt_invalid"));
        }
        if let Some(nbf) = claims.get("nbf") {
            let nbf = nbf
                .as_u64()
                .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;
            let now_secs = now
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::access_denied("k8s_jwt_invalid"))?
                .as_secs();
            if now_secs < nbf {
                return Err(Error::access_denied("k8s_jwt_invalid"));
            }
        }
        let exp = data
            .claims
            .get("exp")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;
        let expires = UNIX_EPOCH
            .checked_add(Duration::from_secs(exp))
            .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;
        if now >= expires {
            return Err(Error::access_denied("k8s_jwt_invalid"));
        }
        let sub = data
            .claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::access_denied("k8s_subject_not_allowed"))?;
        let subject =
            parse_sa_subject(sub).ok_or_else(|| Error::access_denied("k8s_subject_not_allowed"))?;
        if !self.allowed_subjects.iter().any(|s| s == &subject) {
            return Err(Error::access_denied("k8s_subject_not_allowed"));
        }
        let target = self
            .relay_bindings
            .get(&subject)
            .cloned()
            .unwrap_or_else(|| subject.clone());
        Ok(K8sGrant {
            granted: Granted {
                roles: self.roles.clone(),
                impersonate_roles: self.impersonate_roles.clone(),
                bot_name: None,
                kind: TokenKind::Node,
            },
            subject,
            expires,
            token_digest: digest(jwt),
            target,
            binding: self.binding.clone(),
        })
    }
}

fn digest(value: &str) -> String {
    let mut context = Context::new(&SHA256);
    context.update(value.as_bytes());
    hex::encode(context.finish().as_ref())
}

/// Derive the accepted signature algorithm **structurally from the JWK's key type** — never from the
/// token header. Symmetric keys (`oct`) and unsupported curves are rejected, so no HMAC algorithm can
/// ever be in the accepted set (algorithm-confusion defense, REQ-168). Kubernetes signs SA tokens with
/// RS256; EC clusters are also supported.
fn algorithm_for_jwk(jwk: &Jwk) -> Result<Algorithm> {
    match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => Ok(Algorithm::RS256),
        AlgorithmParameters::EllipticCurve(ec) => match ec.curve {
            EllipticCurve::P256 => Ok(Algorithm::ES256),
            EllipticCurve::P384 => Ok(Algorithm::ES384),
            _ => Err(Error::access_denied("k8s_jwt_invalid")),
        },
        _ => Err(Error::access_denied("k8s_jwt_invalid")),
    }
}

/// Parse a Kubernetes ServiceAccount subject `system:serviceaccount:<ns>:<name>` into the canonical
/// `<ns>:<name>`. Returns `None` for any other form (REQ-158).
fn parse_sa_subject(sub: &str) -> Option<String> {
    let rest = sub.strip_prefix(SA_PREFIX)?;
    let (ns, name) = rest.split_once(':')?;
    if ns.is_empty() || name.is_empty() || name.contains(':') {
        return None;
    }
    Some(format!("{ns}:{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use std::io;
    use std::sync::Arc;

    const KID: &str = "k8s-key-1";

    fn b64url(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    /// Build (private_pem, public_jwk_json) for an ES256 key with the given kid.
    fn make_ec_key(kid: &str) -> TestResult<(String, serde_json::Value)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| io::Error::other("failed to generate Kubernetes test key"))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| io::Error::other("failed to parse Kubernetes test key"))?;
        let sec1 = key.public_key().as_ref(); // 0x04 || x || y
        let x = b64url(&sec1[1..33]);
        let y = b64url(&sec1[33..65]);
        let private_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": x, "y": y,
            "use": "sig", "alg": "ES256", "kid": kid,
        });
        Ok((private_pem, jwk))
    }

    fn jwks_of(jwks: &[serde_json::Value]) -> TestResult<JwkSet> {
        Ok(serde_json::from_value(serde_json::json!({ "keys": jwks }))?)
    }

    fn sign_es256(private_pem: &str, kid: &str, claims: &serde_json::Value) -> TestResult<String> {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(kid.to_string());
        let key = jsonwebtoken::EncodingKey::from_ec_pem(private_pem.as_bytes())?;
        Ok(jsonwebtoken::encode(&header, claims, &key)?)
    }

    fn now_plus(secs: i64) -> TestResult<i64> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs() as i64;
        Ok(now + secs)
    }

    /// A well-formed SA-token claim set for `system:serviceaccount:pathwarden:agent`.
    fn sa_claims(iss: &str, aud: &str, exp: i64) -> serde_json::Value {
        serde_json::json!({
            "iss": iss,
            "aud": [aud],
            "nbf": exp - 3600,
            "exp": exp,
            "sub": "system:serviceaccount:pathwarden:agent",
        })
    }

    fn token(subjects: &[&str]) -> TestResult<(K8sJoinToken, String)> {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            subjects.iter().map(|s| s.to_string()).collect(),
            vec!["node".into(), "app".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
        )?;
        Ok((jt, jwt))
    }

    #[test]
    fn valid_allowlisted_join_grants_configured_roles() -> TestResult {
        let (jt, jwt) = token(&["pathwarden:agent"])?;
        let grant = jt.validate(&jwt, SystemTime::now())?;
        assert_eq!(grant.granted.roles, vec!["node", "app"]);
        assert_eq!(grant.granted.kind, TokenKind::Node);
        assert_eq!(grant.granted.bot_name, None);
        assert_eq!(grant.subject, "pathwarden:agent");
        Ok(())
    }

    #[test]
    fn subject_not_in_allowlist_is_denied() -> TestResult {
        let (jt, jwt) = token(&["pathwarden:other"])?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_subject_not_allowed")
        );
        Ok(())
    }

    #[test]
    fn empty_allowlist_denies_every_join() -> TestResult {
        let (jt, jwt) = token(&[])?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_subject_not_allowed")
        );
        Ok(())
    }

    #[test]
    fn wrong_issuer_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims("https://evil.example.com", "pathwarden", now_plus(3600)?),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn missing_required_audience_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "someone-else",
                now_plus(3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn expired_token_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(-3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn signature_by_foreign_key_is_denied() -> TestResult {
        // The JWKS advertises key A (kid=KID); the token is signed by a different key that reuses
        // that kid, so the kid resolves but the signature must not verify.
        let (_pem_a, jwk_a) = make_ec_key(KID)?;
        let (pem_b, _jwk_b) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk_a])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &pem_b,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn unknown_kid_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        // Token header names a kid the JWKS does not contain.
        let jwt = sign_es256(
            &priv_pem,
            "some-other-kid",
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn algorithm_confusion_hs256_header_is_denied() -> TestResult {
        // The JWKS key is EC (ES256). An attacker forges an HS256 token using the public key bytes as
        // the HMAC secret and reuses the kid. Because the accepted algorithm is pinned to the key type,
        // the HS256 header is never admitted (REQ-168).
        let (_priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some(KID.to_string());
        let hmac_key = jsonwebtoken::EncodingKey::from_secret(b"public-key-bytes-as-secret");
        let jwt = jsonwebtoken::encode(
            &header,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
            &hmac_key,
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn malformed_subject_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        // A valid signature but a non-ServiceAccount `sub`.
        let claims = serde_json::json!({
            "iss": "https://kubernetes.default.svc",
            "aud": ["pathwarden"],
            "nbf": now_plus(-1)?,
            "exp": now_plus(3600)?,
            "sub": "alice",
        });
        let jwt = sign_es256(&priv_pem, KID, &claims)?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_subject_not_allowed")
        );
        Ok(())
    }

    #[test]
    fn parse_sa_subject_accepts_canonical_and_rejects_others() {
        assert_eq!(
            parse_sa_subject("system:serviceaccount:ns1:sa1").as_deref(),
            Some("ns1:sa1")
        );
        assert_eq!(parse_sa_subject("alice"), None);
        assert_eq!(parse_sa_subject("system:serviceaccount:ns-only"), None);
        assert_eq!(parse_sa_subject("system:serviceaccount::name"), None);
        assert_eq!(parse_sa_subject("system:serviceaccount:ns:"), None);
    }

    #[test]
    fn from_jwks_json_parses_valid_and_rejects_malformed() -> TestResult {
        let (_pem, jwk) = make_ec_key(KID)?;
        let good = serde_json::json!({ "keys": [jwk] }).to_string();
        let jt = K8sJoinToken::from_jwks_json(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            &good,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        assert!(jt.is_ok());

        let bad = K8sJoinToken::from_jwks_json(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            "{not valid json",
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        assert!(matches!(bad, Err(Error::BadParameter(_))));
        Ok(())
    }

    #[test]
    fn algorithm_for_jwk_pins_by_key_type_and_rejects_symmetric() -> TestResult {
        let rsa: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "RSA", "n": "abc", "e": "AQAB", "use": "sig", "kid": "r1",
        }))?;
        assert_eq!(algorithm_for_jwk(&rsa)?, Algorithm::RS256);

        let ec: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": "abc", "y": "def", "use": "sig", "kid": "e1",
        }))?;
        assert_eq!(algorithm_for_jwk(&ec)?, Algorithm::ES256);

        let oct: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "oct", "k": "c2VjcmV0", "kid": "o1",
        }))?;
        assert!(
            algorithm_for_jwk(&oct).is_err(),
            "symmetric keys must be rejected"
        );
        Ok(())
    }
    #[test]
    fn unbound_proof_cannot_become_prepared_authority() -> TestResult {
        let (jt, jwt) = token(&["pathwarden:agent"])?;
        let grant = jt.validate(&jwt, SystemTime::now())?;
        assert!(grant
            .into_prepared(&crate::JoinCtx {
                token: jwt,
                method: crate::JoinMethod::Kubernetes,
                target: crate::JoinTarget::KubernetesServiceAccount("node".into()),
            })
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn token_substitution_is_denied_after_binding() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let (jt, jwt) = token(&["pathwarden:agent"])?;
        let jt = jt
            .bind(backend, audit, "k8s-test-substitution", "test")
            .await?;
        let grant = jt.validate(&jwt, SystemTime::now())?;
        let other = format!("{jwt}x");
        assert!(grant
            .into_prepared(&crate::JoinCtx {
                token: other,
                method: crate::JoinMethod::Kubernetes,
                target: crate::JoinTarget::KubernetesServiceAccount("node".into()),
            })
            .is_err());
        Ok(())
    }

    #[test]
    fn missing_expiry_is_denied() -> TestResult {
        let (private_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let mut claims = sa_claims(
            "https://kubernetes.default.svc",
            "pathwarden",
            now_plus(3600)?,
        );
        if let Some(object) = claims.as_object_mut() {
            object.remove("exp");
        } else {
            return Err(io::Error::other("claims object").into());
        }
        let jwt = sign_es256(&private_pem, KID, &claims)?;
        assert!(jt.validate(&jwt, SystemTime::now()).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn binding_reuses_current_revision_and_rebinds_changes() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let (jt, _) = token(&["pathwarden:agent"])?;
        let bound = jt
            .clone()
            .bind(backend.clone(), audit.clone(), "k8s-test-bind", "test")
            .await?;
        let first = backend.get(AUTHORITY_KEY).await?.revision;
        let rebound = jt
            .bind(backend.clone(), audit.clone(), "k8s-test-bind", "test")
            .await?;
        assert_eq!(first, backend.get(AUTHORITY_KEY).await?.revision);
        let changed = K8sJoinToken::new(
            "https://changed",
            vec!["pathwarden".into()],
            rebound.jwks.clone(),
            rebound.allowed_subjects.clone(),
            rebound.roles.clone(),
        )
        .bind(backend.clone(), audit.clone(), "k8s-test-change", "test")
        .await?;
        assert_ne!(first, backend.get(AUTHORITY_KEY).await?.revision);
        assert!(bound.binding.is_some());
        assert!(rebound.binding.is_some());
        assert!(changed.binding.is_some());
        K8sJoinToken::disable(backend.clone(), audit.clone(), "k8s-test-disable", "test").await?;
        assert!(backend.get(AUTHORITY_KEY).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn recovery_requires_live_kubernetes_configuration_authority() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let (token, jwt) = token(&["pathwarden:agent"])?;
        let bound = token
            .bind(backend.clone(), audit.clone(), "recovery-bind", "test")
            .await?;
        let ctx = crate::JoinCtx {
            token: jwt,
            method: crate::JoinMethod::Kubernetes,
            target: crate::JoinTarget::KubernetesServiceAccount("pathwarden:agent".into()),
        };
        let prepared = bound
            .validate(&ctx.token, SystemTime::now())?
            .into_prepared(&ctx)?;
        let operations = crate::JoinOperationStore::new(backend.clone(), audit.clone())?;
        let operation = operations
            .begin("k8s-recovery", &ctx, prepared, Duration::from_secs(60))
            .await?;
        bound.authorize_recovery(&ctx, &operation).await?;
        K8sJoinToken::disable(backend, audit, "recovery-disable", "test").await?;
        assert!(bound.authorize_recovery(&ctx, &operation).await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn authorized_service_account_reuse_keeps_canonical_target_and_expiry() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let (verifier, jwt) = token(&["pathwarden:agent"])?;
        let verifier = verifier
            .bind(backend.clone(), audit.clone(), "reuse-binding", "test")
            .await?;
        let operations = crate::JoinOperationStore::new(backend, audit)?;
        let wrong = crate::JoinCtx {
            token: jwt.clone(),
            method: crate::JoinMethod::Kubernetes,
            target: crate::JoinTarget::KubernetesServiceAccount("node-a".into()),
        };
        assert!(verifier
            .validate(&jwt, SystemTime::now())?
            .into_prepared(&wrong)
            .is_err());
        let ctx = crate::JoinCtx {
            token: jwt.clone(),
            method: crate::JoinMethod::Kubernetes,
            target: crate::JoinTarget::KubernetesServiceAccount("pathwarden:agent".into()),
        };
        let grant = verifier.validate(&jwt, SystemTime::now())?;
        let expires = grant.expires();
        let prepared = grant.into_prepared(&ctx)?;
        let operation = operations
            .begin("pathwarden-agent", &ctx, prepared, Duration::from_secs(7200))
            .await?;
        let consumed = operations.consume(&operation).await?;
        assert_eq!(consumed.granted().kind, TokenKind::Node);
        assert_eq!(consumed.granted().roles, vec!["node", "app"]);
        assert!(consumed.expires() <= expires);
        assert!(consumed.instance_id().is_some());
        assert!(verifier.validate(&jwt, expires).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn bot_profile_accepts_signed_pod_bound_join_and_rejects_issue_audience() -> TestResult {
        let (private_pem, jwk) = make_ec_key(KID)?;
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let profile = K8sBotProfile::new(
            "prod-k8s",
            "7",
            "https://kubernetes.default.svc",
            jwks_of(&[jwk])?,
            "payments",
            "api",
            "sa-uid-1",
            Duration::from_secs(300),
        )?
        .with_bot("payments-bot", "payments-issuer")
        .bind(backend, audit, "op-profile", "operator")
        .await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let claims = serde_json::json!({
            "iss": "https://kubernetes.default.svc",
            "aud": [K8S_BOT_JOIN_AUDIENCE],
            "iat": now - 2, "nbf": now - 2, "exp": now + 60,
            "sub": "system:serviceaccount:payments:api",
            "kubernetes.io": {
                "namespace": "payments",
                "serviceaccount": {"name": "api", "uid": "sa-uid-1"},
                "pod": {"uid": "pod-uid-1"}
            }
        });
        let jwt = sign_es256(&private_pem, KID, &claims)?;
        let proof = profile.verify_enrollment(&jwt, SystemTime::now())?;
        assert_eq!(proof.pod_uid(), "pod-uid-1");
        assert!(profile.verify_issue(&jwt, SystemTime::now()).is_err());
        for (path, value) in [
            ("/iss", serde_json::json!("other")),
            ("/aud", serde_json::json!(["relay"])),
            (
                "/aud",
                serde_json::json!([K8S_BOT_JOIN_AUDIENCE, K8S_BOT_ISSUE_AUDIENCE]),
            ),
            ("/iat", serde_json::json!(now - 301)),
            ("/exp", serde_json::json!(now - 1)),
            ("/nbf", serde_json::json!(now + 5)),
            (
                "/sub",
                serde_json::json!("system:serviceaccount:payments:other"),
            ),
            ("/kubernetes.io/namespace", serde_json::json!("other")),
            (
                "/kubernetes.io/serviceaccount/name",
                serde_json::json!("other"),
            ),
            (
                "/kubernetes.io/serviceaccount/uid",
                serde_json::json!("recreated"),
            ),
            ("/kubernetes.io/pod/uid", serde_json::json!("")),
        ] {
            let mut bad = claims.clone();
            *bad.pointer_mut(path)
                .ok_or_else(|| io::Error::other("missing test claim"))? = value;
            assert!(
                profile
                    .verify_enrollment(&sign_es256(&private_pem, KID, &bad)?, SystemTime::now())
                    .is_err(),
                "{path}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn disabled_bot_profile_rejects_even_a_valid_signed_assertion() -> TestResult {
        let (private_pem, jwk) = make_ec_key(KID)?;
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let profile = K8sBotProfile::new(
            "prod-k8s",
            "7",
            "https://kubernetes.default.svc",
            jwks_of(&[jwk])?,
            "payments",
            "api",
            "sa-uid-1",
            Duration::from_secs(300),
        )?
        .with_bot("payments-bot", "payments-issuer")
        .bind(backend.clone(), audit.clone(), "op-profile", "operator")
        .await?;
        K8sBotProfile::disable(backend, audit, "prod-k8s", "op-disable", "operator").await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let claims = serde_json::json!({
            "iss": "https://kubernetes.default.svc", "aud": [K8S_BOT_JOIN_AUDIENCE],
            "iat": now - 1, "exp": now + 60,
            "sub": "system:serviceaccount:payments:api",
            "kubernetes.io": {"namespace":"payments","serviceaccount":{"name":"api","uid":"sa-uid-1"},"pod":{"uid":"pod-uid-1"}}
        });
        let jwt = sign_es256(&private_pem, KID, &claims)?;
        assert!(profile
            .verify_enrollment_live(&jwt, SystemTime::now())
            .await
            .is_err());
        Ok(())
    }
    #[tokio::test]
    async fn stale_revision_cannot_reactivate_or_disable_newer_profile() -> TestResult {
        let (_, jwk) = make_ec_key(KID)?;
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let profile = |revision: &str| -> TestResult<K8sBotProfile> {
            Ok(K8sBotProfile::new(
                "prod-k8s",
                revision,
                "https://kubernetes.default.svc",
                jwks_of(std::slice::from_ref(&jwk))?,
                "payments",
                "api",
                "sa-uid-1",
                Duration::from_secs(300),
            )?
            .with_bot("payments-bot", "payments-issuer"))
        };
        let _current = profile("2")?
            .bind(backend.clone(), audit.clone(), "op-v2", "operator")
            .await?;
        assert!(profile("1")?
            .bind(backend.clone(), audit.clone(), "op-v1", "stale-replica",)
            .await
            .is_err());
        assert!(K8sBotProfile::disable_if_revision(
            backend.clone(),
            audit.clone(),
            "prod-k8s",
            Some("1"),
            "op-stale-disable",
            "stale-replica",
        )
        .await
        .is_err());
        K8sBotProfile::disable_if_revision(
            backend.clone(),
            audit.clone(),
            "prod-k8s",
            Some("2"),
            "op-disable",
            "operator",
        )
        .await?;
        assert!(profile("1")?
            .bind(
                backend.clone(),
                audit.clone(),
                "op-old-reactivate",
                "stale-replica"
            )
            .await
            .is_err());
        let updated = profile("3")?
            .bind(backend, audit, "op-reviewed-v3", "operator")
            .await?;
        updated.authority_condition().await?;
        Ok(())
    }
}
