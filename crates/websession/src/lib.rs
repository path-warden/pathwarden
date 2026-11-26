//! Grant-backed browser sessions with accepted, revision-bound server-side authority.
//! JWT verification is only a prefilter: every use checks current durable state and policy.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod device_login;

use async_trait::async_trait;
use device_login::DeviceLoginStore;
use pw_audit::{events, AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{authority::AdmissionChecks, Backend, Batch, Condition, Item, Mutation};
use pw_ca::{Issuer, JwtSigningRequest, TlsCertReq};
use pw_errs::{Error, Result};
use pw_identity::grants::{self, AcceptedContextFacts};
use pw_identity::{AuthContext, Identity, Traits};
use pw_locks::revocation::{subject_key, SubjectRevocation};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

const AUDIENCE: &str = "web";
const GENERATION_KEY: &str = "/web_session_generation/current";
pub(crate) const CONFIGURATION_KEY: &str = "/web_session_configuration/current";
const REMEDIATION_GENERATION: u64 = 1;

fn session_key(id: &str) -> String {
    format!("/web_sessions/{id}")
}
fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn condition_key(condition: &Condition) -> &str {
    match condition {
        Condition::Absent { key }
        | Condition::Present { key }
        | Condition::Revision { key, .. } => key,
    }
}
fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::internal("session authority encode"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    #[serde(flatten)]
    pub context: AcceptedContextFacts,
    pub source_context: AcceptedContextFacts,
    pub issued_at: SystemTime,
    pub renewed_at: Option<SystemTime>,
    pub generation: u64,
    pub authority_checks: Vec<Condition>,
    pub release_ref: ReleaseRef,
}
impl Session {
    pub fn needs_renewal(&self, now: SystemTime) -> bool {
        let issued = unix(self.issued_at);
        let exp = unix(self.context.expires_at);
        exp <= issued || unix(now) >= exp - (exp - issued) / 4
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims<S = String, R = Vec<String>, T = Traits> {
    sub: S,
    jti: S,
    iss: S,
    aud: S,
    iat: u64,
    exp: u64,
    roles: R,
    traits: T,
    connector_id: S,
    operation_id: S,
    phase: S,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
enum PreparationState {
    Pending,
    Signing {
        effect_revision: String,
        authority: Condition,
    },
    Signed {
        effect_revision: String,
        authority: Condition,
        token: String,
        signing_release: ReleaseRef,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Preparation {
    fingerprint: String,
    mode: String,
    session: Session,
    source_revision: Option<String>,
    grant_id: Option<String>,
    login_token_id: Option<String>,
    checks: Vec<Condition>,
    state: PreparationState,
    release_ref: ReleaseRef,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Generation {
    value: u64,
    release_ref: ReleaseRef,
}
#[derive(Debug, Clone)]
pub struct ValidateResult {
    pub session: Session,
    pub renewed_token: Option<String>,
    pub context: AuthContext,
}
#[derive(Debug, Clone)]
pub struct CompletedLogin {
    pub identity: Identity,
    pub connector_id: String,
    pub connector_revision: Option<u64>,
    pub authentication_methods: Vec<String>,
    pub oidc_subject_binding: Option<String>,
    pub saml_subject_binding: Option<String>,
    pub saml_logout: Option<pw_identity::SamlLogoutContext>,
    pub source_binding: String,
    pub source_ip: Option<IpAddr>,
    pub credential_expires_at: SystemTime,
    pub flow_id: String,
    pub checks: Vec<Condition>,
    pub login_token_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcceptedConfiguration {
    fingerprint: String,
    release_ref: ReleaseRef,
}

#[derive(Debug, Clone)]
pub struct SessionCredentialOrigin {
    pub operation_id: String,
    pub session_id: String,
    pub expires_at: SystemTime,
    pub checks: AdmissionChecks,
}

#[derive(Debug)]
pub struct SessionDecision {
    pub identity: Identity,
    pub connector_id: String,
    pub expires_at: SystemTime,
    pub administrative: bool,
    pub checks: AdmissionChecks,
}
#[async_trait]
pub trait SessionPolicy: Send + Sync {
    fn configuration(&self) -> Result<Vec<u8>>;
    async fn resolve(&self, context: &AuthContext, now: SystemTime) -> Result<SessionDecision>;
}
#[async_trait]
pub trait SessionManager: Send + Sync {
    fn is_bound_to(&self, backend: &dyn Backend) -> bool;
    async fn credential_origin(&self, context: &AuthContext) -> Result<SessionCredentialOrigin>;
    async fn complete_login(
        &self,
        operation_id: &str,
        login: CompletedLogin,
    ) -> Result<AuthContext>;
    async fn redeem_grant(&self, grant_handle: &str, source_binding: &str) -> Result<AuthContext>;
    async fn issue(&self, operation_id: &str, context: &AuthContext) -> Result<(String, Session)>;
    async fn validate(&self, token: &str) -> Result<ValidateResult>;
    async fn authorize(&self, context: &AuthContext, username: &str) -> Result<AdmissionChecks>;
    async fn renew(
        &self,
        operation_id: &str,
        context: &AuthContext,
        session_id: &str,
    ) -> Result<(String, Session)>;
    async fn revoke(&self, context: &AuthContext, session_id: &str) -> Result<()>;
    async fn revoke_all(&self, context: &AuthContext, username: &str) -> Result<()>;
    async fn get_by_id(&self, context: &AuthContext, session_id: &str) -> Result<Session>;
    async fn activate_remediation(&self, replace_policy: Option<&str>) -> Result<()>;
}
#[derive(Serialize)]
enum SessionRequest<'a> {
    Issue {
        grant_id: &'a str,
        source_binding: &'a str,
    },
    Renew {
        session_id: &'a str,
        source_binding: &'a str,
        actor: &'a str,
        caller_flow: &'a str,
    },
}

pub struct Manager {
    backend: Arc<dyn Backend>,
    issuer: Arc<dyn Issuer>,
    audit: Arc<dyn Log>,
    cluster: String,
    policy: Arc<dyn SessionPolicy>,
    configuration_fingerprint: String,
    device_logins: DeviceLoginStore,
}
impl Manager {
    pub fn new(
        backend: Arc<dyn Backend>,
        issuer: Arc<dyn Issuer>,
        cluster: impl Into<String>,
        audit: Arc<dyn Log>,
        policy: Arc<dyn SessionPolicy>,
    ) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied(
                "websession issuer and audit must use the same backend",
            ));
        }
        let configuration = policy.configuration()?;
        let configuration_fingerprint =
            hex::encode(ring::digest::digest(&ring::digest::SHA256, &configuration).as_ref());
        let device_logins = DeviceLoginStore::new(backend.clone(), audit.clone())?;
        Ok(Self {
            backend,
            issuer,
            audit,
            cluster: cluster.into(),
            policy,
            configuration_fingerprint,
            device_logins,
        })
    }
    fn stable_id(operation_id: &str, suffix: &str) -> String {
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            format!("{operation_id}:{suffix}").as_bytes(),
        );
        hex::encode(&digest.as_ref()[..16])
    }
    fn prep_key(operation_id: &str) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, operation_id.as_bytes());
        format!("/web_session_prepared/{}", hex::encode(digest.as_ref()))
    }
    fn fingerprint(&self, operation_id: &str, request: &SessionRequest<'_>) -> Result<String> {
        let bytes = encoded(&(&self.cluster, operation_id, request))?;
        Ok(hex::encode(
            ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref(),
        ))
    }
    async fn verify_revision(&self, release: &ReleaseRef, revision: &str) -> Result<()> {
        let receipt = self
            .audit
            .check_release(release)
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::access_denied("session acceptance missing"),
                other => other,
            })?;
        if receipt.committed_revision != revision {
            return Err(Error::access_denied(
                "session revision does not match accepted evidence",
            ));
        }
        Ok(())
    }
    async fn generation(&self) -> Result<(u64, Condition)> {
        let item = self.backend.get(GENERATION_KEY).await?;
        let generation: Generation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid session remediation generation"))?;
        if generation.value != REMEDIATION_GENERATION
            || generation.release_ref.phase != "session.generation"
            || generation.release_ref.operation_id != "session-remediation-v1"
        {
            return Err(Error::access_denied(
                "session remediation generation is not supported",
            ));
        }
        self.verify_revision(&generation.release_ref, &item.revision)
            .await?;
        Ok((
            generation.value,
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
        ))
    }
    async fn subject_guard(&self, username: &str) -> Result<Condition> {
        let key = subject_key(username);
        match self.backend.get(&key).await {
            Ok(item) => {
                let marker: SubjectRevocation = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid subject revocation marker"))?;
                self.verify_revision(&marker.release_ref, &item.revision)
                    .await?;
                Ok(Condition::Revision {
                    key,
                    revision: item.revision,
                })
            }
            Err(Error::NotFound(_)) => Ok(Condition::Absent { key }),
            Err(error) => Err(error),
        }
    }
    async fn configuration_guard(&self) -> Result<Condition> {
        let item = self
            .backend
            .get(CONFIGURATION_KEY)
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::access_denied("session configuration is not accepted"),
                other => other,
            })?;
        let accepted: AcceptedConfiguration = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid accepted session configuration"))?;
        if accepted.fingerprint != self.configuration_fingerprint
            || accepted.release_ref.phase != "session.configuration"
        {
            return Err(Error::access_denied(format!(
                "session configuration mismatch; current fingerprint {}",
                accepted.fingerprint
            )));
        }
        self.verify_revision(&accepted.release_ref, &item.revision)
            .await?;
        Ok(Condition::Revision {
            key: item.key,
            revision: item.revision,
        })
    }
    async fn session_item(&self, id: &str) -> Result<Item> {
        self.backend.get(&session_key(id)).await
    }
    async fn accepted_session(
        &self,
        id: &str,
    ) -> Result<(Session, String, AuthContext, Vec<Condition>)> {
        let accepted = grants::read_session_context(&self.backend, &self.audit, id)
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::unauthenticated("session revoked or expired"),
                other => other,
            })?;
        let session: Session = serde_json::from_slice(&accepted.item.value)
            .map_err(|_| Error::unauthenticated("invalid session record"))?;
        let (generation, generation_check) = self.generation().await?;
        // Pin cutover and revocation fences for the session lifetime. Dynamic policy
        // predicates describe its admission snapshot and are re-read on every use.
        let mut guards = vec![
            generation_check,
            self.configuration_guard().await?,
            self.subject_guard(&session.context.identity.username)
                .await?,
        ];
        if session.generation != generation
            || !guards
                .iter()
                .all(|guard| session.authority_checks.contains(guard))
            || session.id != Self::stable_id(&session.context.flow_id, "session")
        {
            return Err(Error::unauthenticated(
                "session authority generation or identity is invalid",
            ));
        }
        // Do not refresh a delegated source epoch to its current value: that would
        // resurrect a cookie on the first request after deprovisioning.
        for ancestor in session.authority_checks.iter().filter(|check| {
            pw_locks::revocation::subject_epoch_condition(check).is_some()
        }) {
            if !guards.contains(ancestor) {
                guards.push(ancestor.clone());
            }
        }
        guards.push(Condition::Revision {
            key: accepted.item.key.clone(),
            revision: accepted.item.revision.clone(),
        });
        Ok((session, accepted.item.revision, accepted.context, guards))
    }
    async fn decision(&self, context: &AuthContext) -> Result<SessionDecision> {
        let now = SystemTime::now();
        if context.expires_at() <= now {
            return Err(Error::unauthenticated("authentication context expired"));
        }
        let mut decision = self.policy.resolve(context, now).await?;
        if decision.identity.username != context.identity().username
            || decision.connector_id != context.connector_id()
            || (decision.identity.mfa_verified && !context.source_identity().mfa_verified)
        {
            return Err(Error::access_denied(
                "session policy changed authentication identity",
            ));
        }
        decision.expires_at = decision.expires_at.min(context.source_expires_at());
        if context.certificate().is_none() && context.grant_id().is_none() {
            decision
                .identity
                .roles
                .retain(|role| context.identity().roles.contains(role));
            decision.identity.traits.retain(|key, values| {
                let Some(issued) = context.identity().traits.get(key) else {
                    return false;
                };
                values.retain(|value| issued.contains(value));
                !values.is_empty()
            });
        }
        if decision.expires_at <= now || decision.identity.roles.is_empty() {
            return Err(Error::access_denied(
                "session policy permits no current authority",
            ));
        }
        decision.administrative &= decision.identity.roles.iter().any(|role| role == "admin");
        decision
            .checks
            .add_conditions(vec![self.configuration_guard().await?]);
        decision.checks.check()?;
        Ok(decision)
    }
    async fn current_session(
        &self,
        id: &str,
    ) -> Result<(Session, String, AuthContext, AdmissionChecks)> {
        let (mut session, revision, context, guards) = self.accepted_session(id).await?;
        let mut decision = self.decision(&context).await?;
        let context = context.attenuate_session(
            decision.identity,
            decision.expires_at.min(context.expires_at()),
        )?;
        session.context.identity = context.identity().clone();
        session.context.expires_at = context.expires_at();
        decision.checks.add_conditions(guards);
        Ok((session, revision, context, decision.checks))
    }
    async fn credential_origin(&self, context: &AuthContext) -> Result<SessionCredentialOrigin> {
        if context.certificate().is_some() || context.grant_id().is_some() {
            return Err(Error::access_denied(
                "credential origins require an accepted browser session",
            ));
        }
        let session_id = Self::stable_id(context.flow_id(), "session");
        let (session, _, current, checks) = self.current_session(&session_id).await?;
        if context.flow_id() != current.flow_id()
            || context.source_binding() != current.source_binding()
            || context.oidc_subject_binding() != current.oidc_subject_binding()
            || context.connector_id() != current.connector_id()
            || context.authentication_methods() != current.authentication_methods()
            || context.identity().username != current.identity().username
            || context.source_identity().username != current.source_identity().username
            || (context.source_identity().mfa_verified && !current.source_identity().mfa_verified)
            || (context.identity().mfa_verified && !current.identity().mfa_verified)
            || context.expires_at() > current.expires_at()
            || context.source_expires_at() > current.source_expires_at()
            || !context
                .identity()
                .roles
                .iter()
                .all(|role| current.identity().roles.contains(role))
            || !context.identity().traits.iter().all(|(key, values)| {
                current
                    .identity()
                    .traits
                    .get(key)
                    .is_some_and(|current_values| {
                        values.iter().all(|value| current_values.contains(value))
                    })
            })
        {
            return Err(Error::access_denied(
                "credential origin context is not the current accepted session",
            ));
        }
        let expires_at = context
            .expires_at()
            .min(current.expires_at())
            .min(context.source_expires_at())
            .min(current.source_expires_at());
        if expires_at <= SystemTime::now() {
            return Err(Error::unauthenticated("session credential origin expired"));
        }
        Ok(SessionCredentialOrigin {
            operation_id: session.release_ref.operation_id,
            session_id: session.id,
            expires_at,
            checks,
        })
    }
    async fn authorize(&self, context: &AuthContext, username: &str) -> Result<AdmissionChecks> {
        let decision = self.decision(context).await?;
        if context.identity().username != username && !decision.administrative {
            return Err(Error::access_denied(
                "session subject requires current administrative authority",
            ));
        }
        let mut checks = decision.checks;
        checks.add_conditions(vec![
            self.generation().await?.1,
            self.subject_guard(&context.identity().username).await?,
        ]);
        if context.certificate().is_none() {
            if context.grant_id().is_some() {
                return Err(Error::access_denied(
                    "login grants authorize issuance, not session administration",
                ));
            }
            let id = Self::stable_id(context.flow_id(), "session");
            let (session, _, _, guards) = self.accepted_session(&id).await?;
            if session.context.source_binding != context.source_binding()
                || session.context.identity.username != context.identity().username
            {
                return Err(Error::access_denied("session caller binding changed"));
            }
            checks.add_conditions(guards);
        }
        checks.check()?;
        Ok(checks)
    }
    async fn load_preparation(&self, operation_id: &str) -> Result<Option<(Preparation, String)>> {
        let item = match self.backend.get(&Self::prep_key(operation_id)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let preparation: Preparation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid prepared session operation"))?;
        self.verify_revision(&preparation.release_ref, &item.revision)
            .await?;
        let phase = match &preparation.state {
            PreparationState::Pending => "session.prepare",
            PreparationState::Signing { .. } => "session.signing",
            PreparationState::Signed { .. } => "session.signed",
        };
        if preparation.release_ref.operation_id != operation_id
            || preparation.release_ref.phase != phase
            || preparation.session.release_ref.operation_id != operation_id
            || preparation.session.release_ref.phase != "session.outcome"
            || !matches!(preparation.mode.as_str(), "issue" | "renew")
            || (preparation.mode == "issue"
                && (preparation.grant_id.is_none()
                    || preparation.session.context.flow_id != operation_id))
            || preparation.session.id
                != Self::stable_id(&preparation.session.context.flow_id, "session")
            || preparation.session.context.grant_id.is_some()
            || preparation.session.source_context.grant_id.is_some()
            || preparation.checks.is_empty()
        {
            return Err(Error::access_denied(
                "session preparation identity mismatch",
            ));
        }
        let configuration = self.configuration_guard().await?;
        let configuration_present =
            preparation
                .checks
                .iter()
                .any(|check| match (check, &configuration) {
                    (
                        Condition::Revision {
                            key: left_key,
                            revision: left_revision,
                        },
                        Condition::Revision {
                            key: right_key,
                            revision: right_revision,
                        },
                    ) => left_key == right_key && left_revision == right_revision,
                    _ => false,
                });
        if !configuration_present {
            return Err(Error::access_denied(
                "session preparation configuration is no longer current",
            ));
        }
        if SystemTime::now() >= preparation.session.context.expires_at {
            return Err(Error::unauthenticated("prepared session expired"));
        }
        Ok(Some((preparation, item.revision)))
    }
    async fn commit_preparation(
        &self,
        previous: Option<String>,
        preparation: &Preparation,
    ) -> Result<String> {
        let operation_id = &preparation.release_ref.operation_id;
        let key = Self::prep_key(operation_id);
        let mut checks = preparation.checks.clone();
        checks.push(match previous {
            Some(revision) => Condition::Revision {
                key: key.clone(),
                revision,
            },
            None => Condition::Absent { key: key.clone() },
        });
        match &preparation.state {
            PreparationState::Signing {
                effect_revision,
                authority,
            }
            | PreparationState::Signed {
                effect_revision,
                authority,
                ..
            } => {
                checks.push(Condition::Revision {
                    key: session_key(&preparation.session.id),
                    revision: effect_revision.clone(),
                });
                checks.push(authority.clone());
            }
            PreparationState::Pending => {}
        }
        let expires = preparation.session.context.expires_at;
        let event = AuditEvent::new("session.prepare")
            .for_operation(operation_id, &preparation.release_ref.phase)
            .with("session_id", &preparation.session.id);
        let receipt = self
            .audit
            .commit(
                AuditIntent::new(event, vec![], Some(expires)),
                Batch {
                    operation_id: format!("{operation_id}:{}", preparation.release_ref.phase),
                    checks,
                    writes: vec![Mutation::Put(
                        Item::new(key, encoded(preparation)?).with_expiry(expires),
                    )],
                },
            )
            .await?;
        Ok(receipt.committed_revision)
    }
    async fn run(
        &self,
        operation_id: &str,
        request: SessionRequest<'_>,
        caller: &AuthContext,
        extra_checks: &[Condition],
    ) -> Result<(String, Session)> {
        if operation_id.is_empty() {
            return Err(Error::bad_parameter("session operation ID is required"));
        }
        let fingerprint = self.fingerprint(operation_id, &request)?;
        if let Some((preparation, revision)) = self.load_preparation(operation_id).await? {
            if preparation.fingerprint != fingerprint {
                return Err(Error::already_exists("session operation payload conflict"));
            }
            let mut admission = self.decision(caller).await?.checks;
            admission.add_conditions(extra_checks.to_vec());
            return admission
                .commit(|fresh| self.resume(preparation, revision, fresh))
                .await;
        }
        let now = SystemTime::now();
        let (generation, generation_check) = self.generation().await?;
        let (
            mode,
            id,
            source,
            decision,
            source_revision,
            grant_id,
            login_token_id,
            mut checks,
            mut authority_checks,
            mut extra_admission,
        ) = match request {
            SessionRequest::Issue {
                grant_id,
                source_binding,
            } => {
                let grant =
                    grants::read_grant(&self.backend, &self.audit, grant_id, source_binding)
                        .await?;
                if grant.context.flow_id() != operation_id || caller.grant_id() != Some(grant_id) {
                    return Err(Error::access_denied("grant operation binding mismatch"));
                }
                let decision = self.decision(&grant.context).await?;
                let mut checks = grant.record.source_checks;
                checks.push(grant.check);
                let mut source = grant.record.context;
                source.grant_id = None;
                (
                    "issue",
                    Self::stable_id(operation_id, "session"),
                    source,
                    decision,
                    None,
                    Some(grant_id.to_owned()),
                    grant.record.login_token_id,
                    checks,
                    vec![],
                    None,
                )
            }
            SessionRequest::Renew { session_id, .. } => {
                let (session, revision, target, guards) = self.accepted_session(session_id).await?;
                let caller_admission = self
                    .authorize(caller, &session.context.identity.username)
                    .await?;
                let mut checks = caller_admission.conditions().to_vec();
                // The target revision is checked by the effect transition, which deliberately
                // replaces it. Other caller/source guards remain live through final publication.
                checks.retain(|check| condition_key(check) != session_key(session_id));
                let mut decision = self.decision(&target).await?;
                decision.checks.add_conditions(guards);
                (
                    "renew",
                    session.id,
                    session.source_context,
                    decision,
                    Some(revision),
                    None,
                    None,
                    checks,
                    vec![],
                    Some(caller_admission),
                )
            }
        };
        // The grant is consumed at issuance. Its revocation ancestors, unlike the
        // one-shot grant and callback predicates, must survive issuance and renewal.
        if source_revision.is_none() {
            let primary = subject_key(&decision.identity.username);
            authority_checks.extend(checks.iter().filter(|check| {
                pw_locks::revocation::subject_epoch_condition(check).is_some_and(|key| key != primary)
            }).cloned());
        }
        let mut admission = decision.checks;
        if let Some(extra) = extra_admission.take() {
            admission.extend(extra);
        }
        admission.add_conditions(extra_checks.to_vec());
        let effect_key = session_key(&id);
        authority_checks.extend(
            admission
                .conditions()
                .iter()
                .filter(|check| source_revision.is_none() || condition_key(check) != effect_key)
                .cloned(),
        );
        authority_checks.push(generation_check);
        authority_checks.push(self.subject_guard(&decision.identity.username).await?);
        checks.extend(authority_checks.clone());
        let mut effective = source.clone();
        effective.identity = decision.identity;
        effective.expires_at =
            pw_backend::canonical_expiry(decision.expires_at.min(source.expires_at))?;
        let preparation = Preparation {
            fingerprint: fingerprint.clone(),
            mode: mode.into(),
            session: Session {
                id,
                context: effective,
                source_context: source,
                issued_at: now,
                renewed_at: (mode == "renew").then_some(now),
                generation,
                authority_checks,
                release_ref: ReleaseRef {
                    operation_id: operation_id.into(),
                    phase: "session.outcome".into(),
                },
            },
            source_revision,
            grant_id,
            login_token_id,
            checks,
            state: PreparationState::Pending,
            release_ref: ReleaseRef {
                operation_id: operation_id.into(),
                phase: "session.prepare".into(),
            },
        };
        let (preparation, revision) = match self.commit_preparation(None, &preparation).await {
            Ok(revision) => (preparation, revision),
            Err(Error::AlreadyExists(_)) => self
                .load_preparation(operation_id)
                .await?
                .ok_or_else(|| Error::unavailable("session preparation unavailable"))?,
            Err(error) => return Err(error),
        };
        if preparation.fingerprint != fingerprint {
            return Err(Error::already_exists("session operation payload conflict"));
        }
        admission
            .commit(|fresh| self.resume(preparation, revision, fresh))
            .await
    }
    async fn effect_revision(
        &self,
        preparation: &Preparation,
        preparation_revision: &str,
    ) -> Result<String> {
        let operation_id = &preparation.release_ref.operation_id;
        let release = ReleaseRef {
            operation_id: operation_id.clone(),
            phase: "session.effect".into(),
        };
        match self.audit.check_release(&release).await {
            Ok(receipt) => {
                let item = self.session_item(&preparation.session.id).await?;
                let session: Session = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid provisional session"))?;
                if item.revision != receipt.committed_revision || session != preparation.session {
                    return Err(Error::access_denied("session effect is no longer current"));
                }
                return Ok(item.revision);
            }
            Err(Error::NotFound(_) | Error::AccessDenied(_)) => {}
            Err(error) => return Err(error),
        }
        let key = session_key(&preparation.session.id);
        let mut checks = preparation.checks.clone();
        checks.push(match &preparation.source_revision {
            Some(revision) => Condition::Revision {
                key: key.clone(),
                revision: revision.clone(),
            },
            None => Condition::Absent { key: key.clone() },
        });
        checks.push(Condition::Revision {
            key: Self::prep_key(operation_id),
            revision: preparation_revision.into(),
        });
        let expires = preparation.session.context.expires_at;
        let receipt = self
            .audit
            .commit(
                AuditIntent::new(
                    AuditEvent::new("session.effect")
                        .for_operation(operation_id, "session.effect")
                        .with("session_id", &preparation.session.id),
                    vec![],
                    Some(expires),
                ),
                Batch {
                    operation_id: format!("{operation_id}:effect"),
                    checks,
                    writes: vec![Mutation::Put(
                        Item::new(key, encoded(&preparation.session)?).with_expiry(expires),
                    )],
                },
            )
            .await?;
        Ok(receipt.committed_revision)
    }
    async fn resume(
        &self,
        mut preparation: Preparation,
        mut revision: String,
        mut fresh: Vec<Condition>,
    ) -> Result<(String, Session)> {
        if preparation.source_revision.is_some() {
            // The effect transition consumes this exact source revision; publication checks
            // its accepted replacement instead. Keep every other caller and policy guard.
            let key = session_key(&preparation.session.id);
            fresh.retain(|check| condition_key(check) != key);
        }
        let operation_id = preparation.release_ref.operation_id.clone();
        if matches!(&preparation.state, PreparationState::Pending) {
            grants::verify_conditions(&self.backend, &preparation.checks).await?;
            let effect_revision = self.effect_revision(&preparation, &revision).await?;
            let signer = self.issuer.jwt_signer().await?;
            if !signer.is_bound_to(self.backend.as_ref()) {
                return Err(Error::access_denied("session signer backend mismatch"));
            }
            let authority = signer.authority_condition();
            preparation.state = PreparationState::Signing {
                effect_revision: effect_revision.clone(),
                authority: authority.clone(),
            };
            preparation.release_ref.phase = "session.signing".into();
            revision = match self.commit_preparation(Some(revision), &preparation).await {
                Ok(revision) => revision,
                Err(Error::AlreadyExists(_)) => {
                    return self.publish_concurrent(&operation_id, fresh).await
                }
                Err(error) => return Err(error),
            };
            let session = &preparation.session;
            let facts = &session.context;
            let claims: Claims<&str, &[String], &Traits> = Claims {
                sub: &facts.identity.username,
                jti: &session.id,
                iss: &self.cluster,
                aud: AUDIENCE,
                iat: unix(session.issued_at),
                exp: unix(facts.expires_at),
                roles: &facts.identity.roles,
                traits: &facts.identity.traits,
                connector_id: &facts.connector_id,
                operation_id: &operation_id,
                phase: "session.outcome",
            };
            let mut checks = preparation.checks.clone();
            checks.extend(fresh.iter().cloned());
            checks.extend([
                Condition::Revision {
                    key: session_key(&session.id),
                    revision: effect_revision.clone(),
                },
                Condition::Revision {
                    key: Self::prep_key(&operation_id),
                    revision: revision.clone(),
                },
            ]);
            let signed = signer
                .sign(JwtSigningRequest {
                    operation_id: &format!("{operation_id}:jwt"),
                    actor: &facts.identity.username,
                    resource: &session.id,
                    claims: &claims,
                    checks,
                    expires: Some(facts.expires_at),
                })
                .await?;
            preparation.state = PreparationState::Signed {
                effect_revision,
                authority,
                token: signed.token,
                signing_release: signed.release_ref,
            };
            preparation.release_ref.phase = "session.signed".into();
            revision = match self.commit_preparation(Some(revision), &preparation).await {
                Ok(revision) => revision,
                Err(Error::AlreadyExists(_)) => {
                    return self.publish_concurrent(&operation_id, fresh).await
                }
                Err(error) => return Err(error),
            };
        }
        self.publish_signed(preparation, revision, fresh).await
    }
    async fn publish_concurrent(
        &self,
        operation_id: &str,
        fresh: Vec<Condition>,
    ) -> Result<(String, Session)> {
        let (preparation, revision) = self
            .load_preparation(operation_id)
            .await?
            .ok_or_else(|| Error::unavailable("session preparation unavailable"))?;
        self.publish_signed(preparation, revision, fresh).await
    }
    async fn publish_signed(
        &self,
        preparation: Preparation,
        preparation_revision: String,
        fresh: Vec<Condition>,
    ) -> Result<(String, Session)> {
        let (effect_revision, authority, token, signing_release) = match preparation.state {
            PreparationState::Signed {
                effect_revision,
                authority,
                token,
                signing_release,
            } => (effect_revision, authority, token, signing_release),
            _ => {
                return Err(Error::indeterminate(
                    "session signing result unavailable; signing is not replayed",
                ))
            }
        };
        let (_, ca_admission) = self.verify(&token).await?;
        ca_admission
            .commit(|authority_checks| async move {
                let mut fresh = fresh;
                fresh.extend(authority_checks);
                self.audit.check_release(&signing_release).await?;
                let session = preparation.session;
                if SystemTime::now() >= session.context.expires_at {
                    return Err(Error::unauthenticated("prepared session expired"));
                }
                match self.audit.check_release(&session.release_ref).await {
                    Ok(_) => {
                        let (current, _, context, guards) =
                            self.accepted_session(&session.id).await?;
                        if current != session {
                            return Err(Error::access_denied(
                                "session outcome is no longer current",
                            ));
                        }
                        let mut admission = self.decision(&context).await?.checks;
                        admission.add_conditions(guards);
                        admission.add_conditions(fresh);
                        return admission
                            .commit(|conditions| async move {
                                self.backend.watermark(&conditions).await?;
                                Ok((token, session))
                            })
                            .await;
                    }
                    Err(Error::NotFound(_) | Error::AccessDenied(_)) => {}
                    Err(error) => return Err(error),
                }
                grants::verify_conditions(&self.backend, &preparation.checks).await?;
                grants::verify_conditions(&self.backend, &fresh).await?;
                let operation_id = &session.release_ref.operation_id;
                let mut checks = preparation.checks;
                checks.extend(fresh);
                checks.extend([
                    Condition::Revision {
                        key: session_key(&session.id),
                        revision: effect_revision,
                    },
                    Condition::Revision {
                        key: Self::prep_key(operation_id),
                        revision: preparation_revision,
                    },
                    authority,
                ]);
                let mut writes = vec![Mutation::Put(
                    Item::new(session_key(&session.id), encoded(&session)?)
                        .with_expiry(session.context.expires_at),
                )];
                if let Some(grant_id) = preparation.grant_id {
                    let grant = grants::read_grant(
                        &self.backend,
                        &self.audit,
                        &grant_id,
                        &session.context.source_binding,
                    )
                    .await?;
                    if grant.context.flow_id() != session.context.flow_id
                        || grant.record.login_token_id != preparation.login_token_id
                    {
                        return Err(Error::access_denied(
                            "grant flow or device target does not match session",
                        ));
                    }
                    let Condition::Revision { key, revision } = grant.check else {
                        return Err(Error::access_denied("grant revision is required"));
                    };
                    checks.push(Condition::Revision {
                        key: key.clone(),
                        revision: revision.clone(),
                    });
                    writes.push(Mutation::Delete {
                        key,
                        expected_revision: Some(revision),
                    });
                } else if preparation.mode == "issue" {
                    return Err(Error::access_denied(
                        "session issuance requires an unconsumed grant",
                    ));
                }
                if let Some(token_id) = preparation.login_token_id {
                    let facts = &session.context;
                    let ttl = facts
                        .expires_at
                        .duration_since(session.issued_at)
                        .map_err(|_| Error::access_denied("invalid device lifetime"))?;
                    let credentials = self
                        .device_logins
                        .prepare_credentials(
                            &token_id,
                            self.issuer.as_ref(),
                            TlsCertReq {
                                operation_id: format!("{operation_id}:cli-tls"),
                                actor: facts.identity.username.clone(),
                                username: facts.identity.username.clone(),
                                roles: facts.identity.roles.clone(),
                                traits: facts.identity.traits.clone(),
                                cluster: self.cluster.clone(),
                                ttl,
                                expires: Some(facts.expires_at),
                                renewable: false,
                                bot_name: None,
                                pinned_ip: None,
                                route_to_app: None,
                                route_to_database: None,
                                route_to_cluster: None,
                                bot_instance: None,
                                generation: None,
                                mfa_verified: facts.identity.mfa_verified,
                                host_binding: None,
                                // Publication consumes the grant and provisional session guards. The signer
                                // retains only the authority predicates that survive that transition.
                                checks: session.authority_checks.clone(),
                            },
                            checks.clone(),
                        )
                        .await?;
                    let (device_checks, device_writes) = self
                        .device_logins
                        .prepare_fulfillment(&token_id, &session, &credentials)
                        .await?;
                    checks.extend(device_checks);
                    writes.extend(device_writes);
                }
                let event = AuditEvent::new(events::SESSION_START)
                    .for_operation(operation_id, "session.outcome")
                    .with("session_id", &session.id)
                    .with("username", &session.context.identity.username);
                let receipt = self
                    .audit
                    .commit(
                        AuditIntent::new(event, vec![], Some(session.context.expires_at)),
                        Batch {
                            operation_id: format!("{operation_id}:outcome"),
                            checks,
                            writes,
                        },
                    )
                    .await?;
                let (current, revision, context, guards) =
                    self.accepted_session(&session.id).await?;
                if revision != receipt.committed_revision || current != session {
                    return Err(Error::access_denied("session outcome is no longer current"));
                }
                let mut admission = self.decision(&context).await?.checks;
                admission.add_conditions(guards);
                admission
                    .commit(|conditions| async move {
                        self.backend.watermark(&conditions).await?;
                        Ok((token, session))
                    })
                    .await
            })
            .await
    }
    async fn revoke_item(
        &self,
        item: Item,
        session: Session,
        kind: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        let operation_id = format!("revoke:{}:{}", session.id, item.revision);
        let event = AuditEvent::new(kind)
            .for_operation(&operation_id, "session.revoke")
            .with("session_id", &session.id)
            .with("username", &session.context.identity.username);
        let release = event.release_ref();
        let mut checks = checks;
        checks.push(Condition::Revision {
            key: item.key.clone(),
            revision: item.revision.clone(),
        });
        // Denial is effective even when evidence acceptance subsequently fails.
        self.audit
            .stage(
                AuditIntent::new(event, vec![], None),
                Batch {
                    operation_id,
                    checks,
                    writes: vec![Mutation::Delete {
                        key: item.key,
                        expected_revision: Some(item.revision),
                    }],
                },
            )
            .await?;
        self.audit.accept(&release).await.map(|_| ())
    }
    async fn activate_generation(&self) -> Result<()> {
        match self.generation().await {
            Ok(_) => return Ok(()),
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let legacy = self
            .backend
            .get_range("/web_sessions/", "/web_sessions0", 0)
            .await?;
        let release = ReleaseRef {
            operation_id: "session-remediation-v1".into(),
            phase: "session.generation".into(),
        };
        let generation = Generation {
            value: REMEDIATION_GENERATION,
            release_ref: release.clone(),
        };
        let event = AuditEvent::new("session.remediation.activated")
            .for_operation(&release.operation_id, &release.phase);
        let result = self
            .audit
            .commit(
                AuditIntent::new(event, vec![], None),
                Batch {
                    operation_id: release.operation_id.clone(),
                    checks: vec![Condition::Absent {
                        key: GENERATION_KEY.into(),
                    }],
                    writes: vec![Mutation::Put(Item::new(
                        GENERATION_KEY,
                        encoded(&generation)?,
                    ))],
                },
            )
            .await;
        if let Err(error) = result {
            return match self.generation().await {
                Ok(_) => Ok(()),
                Err(_) => Err(error),
            };
        }
        let (_, guard) = self.generation().await?;
        for (index, chunk) in legacy.chunks(900).enumerate() {
            let mut checks = vec![guard.clone()];
            let mut writes = Vec::with_capacity(chunk.len());
            for item in chunk {
                checks.push(Condition::Revision {
                    key: item.key.clone(),
                    revision: item.revision.clone(),
                });
                writes.push(Mutation::Delete {
                    key: item.key.clone(),
                    expected_revision: Some(item.revision.clone()),
                });
            }
            let operation = format!("session-remediation-v1:cleanup:{index}");
            self.audit
                .commit(
                    AuditIntent::new(
                        AuditEvent::new("session.remediation.cleaned")
                            .for_operation(&operation, "session.cleanup"),
                        vec![],
                        None,
                    ),
                    Batch {
                        operation_id: operation,
                        checks,
                        writes,
                    },
                )
                .await?;
        }
        Ok(())
    }

    async fn verify(&self, token: &str) -> Result<(Claims, AdmissionChecks)> {
        let signer = self.issuer.jwt_signer().await?;
        if !signer.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable(
                "session verification authority uses a different backend",
            ));
        }
        signer.verify(token, AUDIENCE).await
    }
}
#[async_trait]
impl SessionManager for Manager {
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.backend), backend as *const dyn Backend)
    }

    async fn complete_login(
        &self,
        operation_id: &str,
        login: CompletedLogin,
    ) -> Result<AuthContext> {
        if operation_id.is_empty()
            || login.flow_id != operation_id
            || login.source_binding.is_empty()
            || login.identity.username.is_empty()
            || login.connector_id.is_empty()
            || login.authentication_methods.is_empty()
            || login.checks.is_empty()
        {
            return Err(Error::bad_parameter(
                "completed login authority is incomplete",
            ));
        }
        let mut checks = login.checks;
        checks.push(self.configuration_guard().await?);
        if let Some(token_id) = login.login_token_id.as_deref() {
            checks.push(
                self.device_logins
                    .login_guard(token_id, &login.connector_id)
                    .await?,
            );
        }
        checks.push(self.generation().await?.1);
        checks.push(self.subject_guard(&login.identity.username).await?);
        let grant = grants::create_grant(
            &self.backend,
            &self.audit,
            operation_id,
            AcceptedContextFacts {
                identity: login.identity,
                connector_id: login.connector_id,
                connector_revision: login.connector_revision,
                authentication_methods: login.authentication_methods,
                saml_logout: login.saml_logout,
                oidc_subject_binding: login.oidc_subject_binding,
                saml_subject_binding: login.saml_subject_binding,
                source_binding: login.source_binding,
                source_ip: login.source_ip,
                expires_at: login.credential_expires_at,
                flow_id: login.flow_id,
                grant_id: None,
            },
            checks,
            login.login_token_id,
        )
        .await?;
        let mut admission = self.decision(&grant.context).await?.checks;
        admission.add_conditions(grant.record.source_checks);
        admission.add_conditions(vec![grant.check]);
        admission
            .commit(|conditions| async move {
                self.backend.watermark(&conditions).await?;
                Ok(grant.context)
            })
            .await
    }
    async fn redeem_grant(&self, grant_handle: &str, source_binding: &str) -> Result<AuthContext> {
        let grant =
            grants::read_grant(&self.backend, &self.audit, grant_handle, source_binding).await?;
        let mut admission = self.decision(&grant.context).await?.checks;
        admission.add_conditions(grant.record.source_checks);
        admission.add_conditions(vec![grant.check]);
        admission
            .commit(|conditions| async move {
                self.backend.watermark(&conditions).await?;
                Ok(grant.context)
            })
            .await
    }
    async fn issue(&self, operation_id: &str, context: &AuthContext) -> Result<(String, Session)> {
        let grant_id = context
            .grant_id()
            .ok_or_else(|| Error::access_denied("completed one-use login grant required"))?;
        if operation_id != context.flow_id() {
            return Err(Error::access_denied("grant operation mismatch"));
        }
        self.run(
            operation_id,
            SessionRequest::Issue {
                grant_id,
                source_binding: context.source_binding(),
            },
            context,
            &[],
        )
        .await
    }
    async fn validate(&self, token: &str) -> Result<ValidateResult> {
        let (claims, mut admission) = self.verify(token).await?;
        let (session, revision, context, guards) = self.accepted_session(&claims.jti).await?;
        let facts = &session.context;
        if claims.sub != facts.identity.username
            || claims.jti != session.id
            || claims.exp != unix(facts.expires_at)
            || claims.iat != unix(session.issued_at)
            || claims.roles != facts.identity.roles
            || claims.traits != facts.identity.traits
            || claims.connector_id != facts.connector_id
            || claims.operation_id != session.release_ref.operation_id
            || claims.phase != session.release_ref.phase
        {
            return Err(Error::unauthenticated(
                "session token does not match its accepted outcome",
            ));
        }
        let decision = self.decision(&context).await?;
        if session.needs_renewal(SystemTime::now()) && decision.expires_at > facts.expires_at {
            let operation_id = format!("renew:{}:{revision}", session.id);
            return admission
                .commit(|conditions| async move {
                    let (renewed_token, renewed) = self
                        .run(
                            &operation_id,
                            SessionRequest::Renew {
                                session_id: &session.id,
                                source_binding: context.source_binding(),
                                actor: &context.identity().username,
                                caller_flow: context.flow_id(),
                            },
                            &context,
                            &conditions,
                        )
                        .await?;
                    let (session, _, context, current) = self.current_session(&renewed.id).await?;
                    current
                        .commit(|conditions| async move {
                            self.backend.watermark(&conditions).await?;
                            Ok(ValidateResult {
                                session,
                                renewed_token: Some(renewed_token),
                                context,
                            })
                        })
                        .await
                })
                .await;
        }
        admission.extend(decision.checks);
        admission.add_conditions(guards);
        admission
            .commit(|conditions| async move {
                self.backend.watermark(&conditions).await?;
                let context = context.attenuate_session(
                    decision.identity,
                    decision.expires_at.min(context.expires_at()),
                )?;
                let mut session = session;
                session.context.identity = context.identity().clone();
                session.context.expires_at = context.expires_at();
                Ok(ValidateResult {
                    session,
                    renewed_token: None,
                    context,
                })
            })
            .await
    }
    async fn credential_origin(&self, context: &AuthContext) -> Result<SessionCredentialOrigin> {
        Manager::credential_origin(self, context).await
    }
    async fn authorize(&self, context: &AuthContext, username: &str) -> Result<AdmissionChecks> {
        Manager::authorize(self, context, username).await
    }
    async fn renew(
        &self,
        operation_id: &str,
        context: &AuthContext,
        session_id: &str,
    ) -> Result<(String, Session)> {
        self.run(
            operation_id,
            SessionRequest::Renew {
                session_id,
                source_binding: context.source_binding(),
                actor: &context.identity().username,
                caller_flow: context.flow_id(),
            },
            context,
            &[],
        )
        .await
    }
    async fn revoke(&self, context: &AuthContext, session_id: &str) -> Result<()> {
        let (session, revision, _, guards) = self.accepted_session(session_id).await?;
        let mut checks = self
            .authorize(context, &session.context.identity.username)
            .await?;
        checks.add_conditions(guards);
        let item = self.session_item(session_id).await?;
        if item.revision != revision {
            return Err(Error::access_denied("session changed before revocation"));
        }
        checks
            .commit(|mut conditions| async move {
                conditions.push(Condition::Revision {
                    key: item.key.clone(),
                    revision: item.revision.clone(),
                });
                self.revoke_item(item, session, "session.revoke", conditions)
                    .await
            })
            .await
    }
    async fn revoke_all(&self, context: &AuthContext, username: &str) -> Result<()> {
        let admission = self.authorize(context, username).await?;
        admission
            .commit(|mut checks| async move {
                let key = subject_key(username);
                let guard = self.subject_guard(username).await?;
                let observed = match &guard {
                    Condition::Revision { revision, .. } => revision.clone(),
                    Condition::Absent { .. } => "absent".into(),
                    _ => return Err(Error::internal("invalid subject revocation guard")),
                };
                checks.push(guard);
                let operation_id = format!(
                    "revoke-all:{}:{observed}",
                    Self::stable_id(username, "subject")
                );
                let release = ReleaseRef {
                    operation_id: operation_id.clone(),
                    phase: "session.revoke_all".into(),
                };
                let event = AuditEvent::new("session.revoke_all")
                    .for_operation(&operation_id, &release.phase)
                    .with("username", username);
                let fence = self
                    .audit
                    .stage(
                        AuditIntent::new(event, vec![], None),
                        Batch {
                            operation_id,
                            checks,
                            writes: vec![Mutation::Put(Item::new(
                                key.clone(),
                                encoded(&SubjectRevocation {
                                    release_ref: release.clone(),
                                })?,
                            ))],
                        },
                    )
                    .await?;
                let mut failure = self.audit.accept(&release).await.err();
                // The subject epoch already denies all old sessions and fences concurrent publication;
                // bounded, monotonic deletions need not put an unbounded range in one backend batch.
                for item in self
                    .backend
                    .get_range("/web_sessions/", "/web_sessions0", 0)
                    .await?
                {
                    let session: Session = match serde_json::from_slice(&item.value) {
                        Ok(session) => session,
                        Err(error) => {
                            failure.get_or_insert_with(|| {
                                Error::internal(format!("session decode: {error}"))
                            });
                            continue;
                        }
                    };
                    if session.context.identity.username == username {
                        if let Err(error) = self
                            .revoke_item(
                                item,
                                session,
                                "session.revoke_all.item",
                                vec![Condition::Revision {
                                    key: key.clone(),
                                    revision: fence.commit_revision.clone(),
                                }],
                            )
                            .await
                        {
                            failure.get_or_insert(error);
                        }
                    }
                }
                failure.map_or(Ok(()), Err)
            })
            .await
    }
    async fn get_by_id(&self, context: &AuthContext, session_id: &str) -> Result<Session> {
        let (session, _, _, mut admission) = self.current_session(session_id).await?;
        admission.extend(
            self.authorize(context, &session.context.identity.username)
                .await?,
        );
        admission
            .commit(|conditions| async move {
                self.backend.watermark(&conditions).await?;
                Ok(session)
            })
            .await
    }
    async fn activate_remediation(&self, replace_policy: Option<&str>) -> Result<()> {
        let current = match self.backend.get(CONFIGURATION_KEY).await {
            Ok(item) => {
                let accepted: AcceptedConfiguration = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid accepted session configuration"))?;
                if item.key != CONFIGURATION_KEY
                    || accepted.release_ref.phase != "session.configuration"
                {
                    return Err(Error::access_denied(
                        "invalid session configuration binding",
                    ));
                }
                self.verify_revision(&accepted.release_ref, &item.revision)
                    .await?;
                if accepted.fingerprint == self.configuration_fingerprint {
                    return self.activate_generation().await;
                }
                let expected = replace_policy.ok_or_else(|| {
                    Error::access_denied(format!(
                        "session configuration mismatch; current fingerprint {}",
                        accepted.fingerprint
                    ))
                })?;
                if expected != accepted.fingerprint {
                    return Err(Error::access_denied(
                        "expected old session configuration fingerprint does not match",
                    ));
                }
                Some(item)
            }
            Err(Error::NotFound(_)) => {
                if replace_policy.is_some() {
                    return Err(Error::access_denied(
                        "no existing session configuration to replace",
                    ));
                }
                None
            }
            Err(error) => return Err(error),
        };
        let old_revision = current
            .as_ref()
            .map(|item| item.revision.as_str())
            .unwrap_or("initial");
        let operation_id = format!(
            "session-configuration:{old_revision}:{}",
            self.configuration_fingerprint
        );
        let release = ReleaseRef {
            operation_id: operation_id.clone(),
            phase: "session.configuration".into(),
        };
        let accepted = AcceptedConfiguration {
            fingerprint: self.configuration_fingerprint.clone(),
            release_ref: release.clone(),
        };
        let check = current.map_or_else(
            || Condition::Absent {
                key: CONFIGURATION_KEY.into(),
            },
            |item| Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
        );
        let result = self
            .audit
            .commit(
                AuditIntent::new(
                    AuditEvent::new("session.configuration.activated")
                        .for_operation(&operation_id, &release.phase)
                        .with("fingerprint", &self.configuration_fingerprint),
                    vec![],
                    None,
                ),
                Batch {
                    operation_id,
                    checks: vec![check],
                    writes: vec![Mutation::Put(Item::new(
                        CONFIGURATION_KEY,
                        encoded(&accepted)?,
                    ))],
                },
            )
            .await;
        if let Err(error) = result {
            return match self.configuration_guard().await {
                Ok(_) => self.activate_generation().await,
                Err(_) => Err(error),
            };
        }
        self.configuration_guard().await?;
        self.activate_generation().await
    }
}

#[cfg(test)]
mod tests;
