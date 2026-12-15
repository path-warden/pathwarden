use crate::registry::{CallbackInput, CandidateVerifier, ProviderErrorCategory, SamlRequest};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TRANSACTION_PREFIX: &str = "/sso/login-transactions/";
const STAGE_PREFIX: &str = "/sso/login-stages/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginProtocol {
    Oidc,
    Github,
    Saml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionPurpose {
    Login,
    CandidateTest,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RequestedAuthContext {
    #[serde(default)]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLoginTransaction {
    pub purpose: TransactionPurpose,
    pub connector: String,
    pub revision: u64,
    pub protocol: LoginProtocol,
    pub redirect_target: Option<String>,
    pub login_token_id: Option<String>,
    pub tester: Option<String>,
    pub requested_auth_context: RequestedAuthContext,
    pub source_binding: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CreatedLoginTransaction {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

impl fmt::Debug for CreatedLoginTransaction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedLoginTransaction")
            .field("state", &"***")
            .field("nonce", &"***")
            .field("pkce_verifier", &"***")
            .finish()
    }
}

pub struct ConsumedLoginTransaction {
    pub purpose: TransactionPurpose,
    pub connector: String,
    pub revision: u64,
    pub protocol: LoginProtocol,
    pub nonce: String,
    pub pkce_verifier: String,
    pub login_token_id: Option<String>,
    pub redirect_target: Option<String>,
    pub callback_uri: Option<String>,
    pub tester: Option<String>,
    pub requested_auth_context: RequestedAuthContext,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub source_binding: String,
    pub saml_request: Option<SamlRequest>,
    /// Backend revision proving the one-use consume CAS.
    pub authority: Condition,
}

/// Durable, non-credential evidence that a candidate callback was verified.
/// Provider assertions and mapped identities are deliberately discarded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateTestResult {
    pub passed: bool,
    pub category: Option<crate::registry::ProviderErrorCategory>,
}

/// Sanitized explanation of the mapping decision shown to an operator.
///
/// This intentionally contains rule identifiers and bounded outcome labels only:
/// claims, assertion values, provider messages, and usernames never cross this
/// boundary. The field is optional for compatibility with older tombstones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingExplanation {
    pub outcome: MappingOutcome,
    #[serde(default)]
    pub matched_rule_ids: Vec<String>,
    #[serde(default)]
    pub released_traits: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingOutcome {
    Matched,
    MissingInput,
    NoMatch,
    ForbiddenTarget,
    StaleTarget,
    MissingReleasedTrait,
    Rejected,
}

/// Exact candidate proof consumed by managed activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateTestProof {
    cluster: String,
    tenant: String,
    pub enrollment_revision: u64,
    pub connector: String,
    pub revision: u64,
    #[serde(default)]
    pub tester: String,
    pub passed: bool,
    pub role_policy_digest: [u8; 32],
    pub material_digest: [u8; 32],
    release: ReleaseRef,
}

pub struct TestProofContext<'a> {
    pub audit: &'a Arc<dyn Log>,
    pub cluster: &'a str,
    pub tenant: &'a str,
    pub enrollment_revision: u64,
    pub role_policy_digest: [u8; 32],
}

/// One-use operator response. Only the verdict is retained in the transaction;
/// effective role names come from the mapper and are not a grant.
#[derive(Serialize, Deserialize)]
pub struct CandidateDiagnostic {
    #[serde(flatten)]
    pub result: CandidateTestResult,
    pub effective_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<MappingExplanation>,
}
fn mapping_explanation_for_error(
    category: ProviderErrorCategory,
    message: &str,
) -> Option<MappingExplanation> {
    if category != ProviderErrorCategory::Mapping {
        return None;
    }
    let outcome =
        if message.contains("MissingReleasedTrait") || message.contains("missing released trait") {
            MappingOutcome::MissingReleasedTrait
        } else if message.contains("missing")
            || message.contains("identify")
            || message.contains("MissingInput")
        {
            MappingOutcome::MissingInput
        } else if message.contains("did not map")
            || message.contains("no role match")
            || message.contains("no authorized")
            || message.contains("NoMatch")
        {
            MappingOutcome::NoMatch
        } else if message.contains("forbidden")
            || message.contains("protected")
            || message.contains("ForbiddenTarget")
        {
            MappingOutcome::ForbiddenTarget
        } else if message.contains("stale") || message.contains("StaleTarget") {
            MappingOutcome::StaleTarget
        } else if message.contains("released")
            || message.contains("trait")
            || message.contains("MissingReleasedTrait")
        {
            MappingOutcome::MissingReleasedTrait
        } else {
            MappingOutcome::Rejected
        };
    Some(MappingExplanation {
        outcome,
        matched_rule_ids: Vec::new(),
        released_traits: Vec::new(),
    })
}



impl fmt::Debug for ConsumedLoginTransaction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConsumedLoginTransaction")
            .field("connector", &self.connector)
            .field("revision", &self.revision)
            .field("nonce", &"***")
            .field("pkce_verifier", &"***")
            .field("redirect_target", &self.redirect_target)
            .field("requested_auth_context", &self.requested_auth_context)
            .field("created_at_unix", &self.created_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("authority", &self.authority)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredConsumedLoginTransaction {
    purpose: TransactionPurpose,
    connector: String,
    revision: u64,
    protocol: LoginProtocol,
    login_token_id: Option<String>,
    #[serde(default)]
    redirect_target: Option<String>,
    #[serde(default)]
    callback_uri: Option<String>,
    tester: Option<String>,
    requested_auth_context: RequestedAuthContext,
    created_at_unix: u64,
    expires_at_unix: u64,
    source_binding: String,
    #[serde(default)]
    saml_request: Option<SamlRequest>,
    #[serde(default)]
    staged_authentication: Option<crate::registry::Authentication>,
    #[serde(default)]
    candidate_test_result: Option<CandidateTestResult>,
}
#[derive(Serialize, Deserialize)]
struct StoredLoginTransaction {
    purpose: TransactionPurpose,
    connector: String,
    revision: u64,
    protocol: LoginProtocol,
    nonce: String,
    pkce_verifier: String,
    #[serde(default)]
    redirect_target: Option<String>,
    #[serde(default)]
    callback_uri: Option<String>,
    requested_auth_context: RequestedAuthContext,
    created_at_unix: u64,
    expires_at_unix: u64,
    login_token_id: Option<String>,
    tester: Option<String>,
    source_binding: String,
    #[serde(default)]
    saml_request: Option<SamlRequest>,
}

pub struct StagedLogin {
    pub state: String,
    pub authentication: crate::registry::Authentication,
    pub connector: String,
    pub revision: u64,
    pub login_token_id: Option<String>,
    pub redirect_target: Option<String>,
    pub expires_at_unix: u64,
    pub source_binding: String,
    pub authority: Condition,
}

pub struct LoginTransactionStore {
    backend: Arc<dyn Backend>,
    ttl: Duration,
}

/// Parameters binding a candidate callback to its draft transaction.
pub struct CandidateTestBinding<'a> {
    pub raw_state: &'a str,
    pub connector: &'a str,
    pub revision: u64,
    pub tester: &'a str,
    pub expected_source_binding: &'a str,
}
impl LoginTransactionStore {
    pub fn new(backend: Arc<dyn Backend>, ttl: Duration) -> Self {
        Self { backend, ttl }
    }
    pub fn bound_to(&self, backend: &Arc<dyn Backend>) -> bool {
        Arc::ptr_eq(&self.backend, backend)
    }

    /// Return the protocol and registered destination of an unconsumed candidate callback. Missing,
    /// malformed, consumed, or expired state is deliberately indistinguishable.
    pub async fn candidate_callback_route(
        &self,
        raw_state: &str,
        connector: &str,
    ) -> Result<Option<(LoginProtocol, Option<String>)>> {
        let item = match self.backend.get(&transaction_key(raw_state)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let stored: StoredLoginTransaction = match serde_json::from_slice(&item.value) {
            Ok(stored) => stored,
            Err(_) => return Ok(None),
        };
        if stored.purpose != TransactionPurpose::CandidateTest
            || stored.connector != connector
            || unix_seconds(SystemTime::now())? >= stored.expires_at_unix
        {
            return Ok(None);
        }
        Ok(Some((stored.protocol, stored.callback_uri)))
    }

    /// Persist the exact callback selected for this transaction before any
    /// provider redirect is emitted.
    pub async fn attach_callback_uri(&self, raw_state: &str, callback_uri: String) -> Result<()> {
        if callback_uri.trim().is_empty() {
            return Err(Error::bad_parameter("callback URI is empty"));
        }
        let key = transaction_key(raw_state);
        let item = self.backend.get(&key).await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        let mut stored: StoredLoginTransaction = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        if stored.callback_uri.is_some() {
            return Err(Error::access_denied("callback URI already selected"));
        }
        stored.callback_uri = Some(callback_uri);
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| Error::internal("login transaction encode failed"))?;
        self.backend.compare_and_swap(item, Item::new(&key, bytes)
            .with_expiry(UNIX_EPOCH + Duration::from_secs(stored.expires_at_unix)))
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        Ok(())
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Persist provider-specific SAML correlation after the outbound request is built.
    pub async fn attach_saml_request(&self, raw_state: &str, mut request: SamlRequest) -> Result<()> {
        let key = transaction_key(raw_state);
        let item = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        let mut stored: StoredLoginTransaction = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        if stored.protocol != LoginProtocol::Saml || stored.saml_request.is_some() {
            return Err(Error::access_denied("invalid or expired login state"));
        }
        request.created_at_unix = Some(stored.created_at_unix);
        stored.saml_request = Some(request);
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| Error::internal("login transaction encode failed"))?;
        self.backend
            .compare_and_swap(
                item,
                Item::new(&key, bytes)
                    .with_expiry(UNIX_EPOCH + Duration::from_secs(stored.expires_at_unix)),
            )
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        Ok(())
    }

    pub async fn stage_saml_result(
        &self,
        raw_state: &str,
        authentication: crate::registry::Authentication,
    ) -> Result<String> {
        let key = transaction_key(raw_state);
        let item = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        let mut stored: StoredConsumedLoginTransaction = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        if stored.purpose != TransactionPurpose::Login
            || stored.protocol != LoginProtocol::Saml
            || stored.connector != authentication.connector
            || stored.staged_authentication.is_some()
            || unix_seconds(SystemTime::now())? >= stored.expires_at_unix
        {
            return Err(Error::access_denied("invalid or expired login state"));
        }
        stored.staged_authentication = Some(authentication);
        let handle = random_hex(24)?;
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| Error::internal("login result encode failed"))?;
        let expiry = UNIX_EPOCH + Duration::from_secs(stored.expires_at_unix);
        let staging_key = stage_key(&handle);
        let stage = serde_json::to_vec(raw_state)
            .map_err(|_| Error::internal("login stage encode failed"))?;
        self.backend
            .conditional_batch(Batch {
                operation_id: format!("saml-stage:{}", item.revision),
                checks: vec![
                    Condition::Revision {
                        key: key.clone(),
                        revision: item.revision,
                    },
                    Condition::Absent {
                        key: staging_key.clone(),
                    },
                ],
                writes: vec![
                    Mutation::Put(Item::new(key, bytes).with_expiry(expiry)),
                    Mutation::Put(Item::new(staging_key, stage).with_expiry(expiry)),
                ],
            })
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        Ok(handle)
    }

    pub async fn staged_state(&self, handle: &str) -> Result<String> {
        let item = self
            .backend
            .get(&stage_key(handle))
            .await
            .map_err(|_| Error::access_denied("invalid or expired login result"))?;
        serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired login result"))
    }

    pub async fn take_staged_saml(
        &self,
        handle: &str,
        expected_source_binding: &str,
    ) -> Result<StagedLogin> {
        let stage_key = stage_key(handle);
        let stage = self
            .backend
            .get(&stage_key)
            .await
            .map_err(|_| Error::access_denied("invalid or expired login result"))?;
        let raw_state: String = serde_json::from_slice(&stage.value)
            .map_err(|_| Error::access_denied("invalid or expired login result"))?;
        let transaction_key = transaction_key(&raw_state);
        let item = self
            .backend
            .get(&transaction_key)
            .await
            .map_err(|_| Error::access_denied("invalid or expired login result"))?;
        let stored: StoredConsumedLoginTransaction = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired login result"))?;
        if stored.source_binding != expected_source_binding
            || unix_seconds(SystemTime::now())? >= stored.expires_at_unix
        {
            return Err(Error::access_denied("invalid or expired login result"));
        }
        let authentication = stored
            .staged_authentication
            .ok_or_else(|| Error::access_denied("invalid or expired login result"))?;
        self.backend
            .compare_and_swap(
                stage,
                Item::new(&stage_key, b"used".to_vec())
                    .with_expiry(UNIX_EPOCH + Duration::from_secs(stored.expires_at_unix)),
            )
            .await
            .map_err(|_| Error::access_denied("invalid or expired login result"))?;
        Ok(StagedLogin {
            state: raw_state,
            authentication,
            connector: stored.connector,
            revision: stored.revision,
            login_token_id: stored.login_token_id,
            redirect_target: stored.redirect_target,
            expires_at_unix: stored.expires_at_unix,
            source_binding: stored.source_binding,
            authority: Condition::Revision {
                key: transaction_key,
                revision: item.revision,
            },
        })
    }

    pub async fn consume_saml(
        &self,
        raw_state: &str,
        connector: &str,
        revision: u64,
    ) -> Result<ConsumedLoginTransaction> {
        self.consume_at(raw_state, connector, revision, "", SystemTime::now())
            .await
    }
    pub async fn create(&self, input: NewLoginTransaction) -> Result<CreatedLoginTransaction> {
        self.create_at(input, SystemTime::now()).await
    }

    pub async fn consume(
        &self,
        raw_state: &str,
        connector: &str,
        revision: u64,
        expected_source_binding: &str,
    ) -> Result<ConsumedLoginTransaction> {
        self.consume_at(
            raw_state,
            connector,
            revision,
            expected_source_binding,
            SystemTime::now(),
        )
        .await
    }

    async fn create_at(
        &self,
        input: NewLoginTransaction,
        now: SystemTime,
    ) -> Result<CreatedLoginTransaction> {
        if input.connector.is_empty() || input.source_binding.is_empty() {
            return Err(Error::bad_parameter("login transaction binding is empty"));
        }
        match input.purpose {
            TransactionPurpose::CandidateTest if input.login_token_id.is_some()
                || input.redirect_target.is_some()
                || input.tester.as_deref().is_none_or(|actor| actor.trim().is_empty()) => {
                return Err(Error::bad_parameter("candidate test requires a tester and no login target"));
            }
            TransactionPurpose::Login if input.tester.is_some() => {
                return Err(Error::bad_parameter("login cannot have a candidate tester"));
            }
            _ => {}
        }
        let state = random_hex(16)?;
        let nonce = random_hex(16)?;
        let pkce_verifier = random_hex(32)?;
        let created_at_unix = unix_seconds(now)?;
        let expires = now
            .checked_add(self.ttl)
            .ok_or_else(|| Error::bad_parameter("login transaction expiry overflow"))?;
        let expires_at_unix = unix_seconds(expires)?;
        let stored = StoredLoginTransaction {
            purpose: input.purpose,
            connector: input.connector,
            revision: input.revision,
            protocol: input.protocol,
            nonce: nonce.clone(),
            pkce_verifier: pkce_verifier.clone(),
            login_token_id: input.login_token_id,
            redirect_target: input.redirect_target,
            callback_uri: None,
            tester: input.tester,
            requested_auth_context: input.requested_auth_context,
            created_at_unix,
            expires_at_unix,
            source_binding: input.source_binding,
            saml_request: None,
        };
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| Error::internal("login transaction encode failed"))?;
        self.backend
            .create(Item::new(transaction_key(&state), bytes).with_expiry(expires))
            .await?;
        Ok(CreatedLoginTransaction {
            state,
            nonce,
            pkce_verifier,
        })
    }
    async fn consume_at(
        &self,
        raw_state: &str,
        connector: &str,
        revision: u64,
        expected_source_binding: &str,
        now: SystemTime,
    ) -> Result<ConsumedLoginTransaction> {
        let key = transaction_key(raw_state);
        let item = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        let stored: StoredLoginTransaction = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        if stored.purpose != TransactionPurpose::Login
            || stored.connector != connector
            || stored.revision != revision
            || (stored.source_binding != expected_source_binding
                && !(expected_source_binding.is_empty() && stored.protocol == LoginProtocol::Saml))
        {
            return Err(Error::access_denied("login state binding mismatch"));
        }
        if unix_seconds(now)? >= stored.expires_at_unix {
            return Err(Error::access_denied("invalid or expired login state"));
        }
        let tombstone = StoredConsumedLoginTransaction {
            purpose: stored.purpose,
            connector: stored.connector.clone(),
            revision: stored.revision,
            protocol: stored.protocol,
            login_token_id: stored.login_token_id.clone(),
            redirect_target: stored.redirect_target.clone(),
            callback_uri: stored.callback_uri.clone(),
            tester: stored.tester.clone(),
            requested_auth_context: stored.requested_auth_context.clone(),
            created_at_unix: stored.created_at_unix,
            expires_at_unix: stored.expires_at_unix,
            source_binding: stored.source_binding.clone(),
            saml_request: stored.saml_request.clone(),
            staged_authentication: None,
            candidate_test_result: None,
        };
        let bytes = serde_json::to_vec(&tombstone)
            .map_err(|_| Error::internal("login transaction tombstone encode failed"))?;
        let consumed = self
            .backend
            .compare_and_swap(
                item,
                Item::new(&key, bytes)
                    .with_expiry(UNIX_EPOCH + Duration::from_secs(stored.expires_at_unix)),
            )
            .await
            .map_err(|_| Error::access_denied("invalid or expired login state"))?;
        Ok(ConsumedLoginTransaction {
            purpose: stored.purpose,
            connector: stored.connector,
            revision: stored.revision,
            protocol: stored.protocol,
            nonce: stored.nonce,
            pkce_verifier: stored.pkce_verifier,
            login_token_id: stored.login_token_id,
            redirect_target: stored.redirect_target,
            callback_uri: stored.callback_uri,
            tester: stored.tester,
            requested_auth_context: stored.requested_auth_context,
            created_at_unix: stored.created_at_unix,
            expires_at_unix: stored.expires_at_unix,
            source_binding: stored.source_binding,
            saml_request: stored.saml_request,
            authority: Condition::Revision {
                key,
                revision: consumed.revision,
            },
        })
    }


    /// Verify a draft callback with the provider before the one-use commit.
    /// Only non-credential evidence is persisted; the provider's authentication
    /// result never leaves this method.
    pub async fn consume_candidate_test_verified(
        &self,
        binding: CandidateTestBinding<'_>,
        callback: CallbackInput,
        verifier: CandidateVerifier,
        context: TestProofContext<'_>,
    ) -> Result<CandidateDiagnostic> {
        let CandidateTestBinding {
            raw_state,
            connector,
            revision,
            tester,
            expected_source_binding,
        } = binding;
        if !context.audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::access_denied("candidate audit authority mismatch"));
        }
        if callback.state != raw_state {
            return Err(Error::access_denied("candidate callback state mismatch"));
        }
        let key = transaction_key(raw_state);
        let item = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::access_denied("invalid or expired candidate test"))?;
        let stored: StoredLoginTransaction = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid or expired candidate test"))?;
        if stored.purpose != TransactionPurpose::CandidateTest
            || stored.connector != connector
            || stored.revision != revision
            || stored.tester.as_deref() != Some(tester)
            || stored.source_binding != verifier.binding(expected_source_binding)
            || stored.login_token_id.is_some()
            || stored.redirect_target.is_some()
        {
            return Err(Error::access_denied("candidate test binding mismatch"));
        }
        if unix_seconds(SystemTime::now())? >= stored.expires_at_unix {
            return Err(Error::access_denied("invalid or expired candidate test"));
        }
        let verified = verifier.authority.provider
            .complete(CallbackInput {
                state: raw_state.to_owned(),
                code: callback.code,
                error: callback.error,
                expected_nonce: Some(stored.nonce.clone()),
                pkce_verifier: Some(stored.pkce_verifier.clone()),
                redirect_uri: stored.callback_uri.clone(),
                saml_request: stored.saml_request.clone(),
            })
            .await;
        let (category, effective_roles, explanation) = match verified {
            Ok(identity) if identity.connector == stored.connector
                && !identity.username.trim().is_empty() && !identity.roles.is_empty() => {
                let explanation = identity.mapping_explanation.or_else(|| {
                    Some(MappingExplanation {
                        outcome: MappingOutcome::Matched,
                        matched_rule_ids: Vec::new(),
                        released_traits: Vec::new(),
                    })
                });
                (None, identity.roles, explanation)
            }
            Ok(_) => (
                Some(ProviderErrorCategory::Mapping),
                Vec::new(),
                Some(MappingExplanation {
                    outcome: MappingOutcome::NoMatch,
                    matched_rule_ids: Vec::new(),
                    released_traits: Vec::new(),
                }),
            ),
            Err(error) => {
                let explanation = mapping_explanation_for_error(error.category, &error.message);
                (Some(error.category), Vec::new(), explanation)
            }
        };
        let result = CandidateTestResult { passed: category.is_none(), category };
        let tombstone = StoredConsumedLoginTransaction {
            purpose: stored.purpose,
            connector: stored.connector.clone(),
            revision: stored.revision,
            protocol: stored.protocol,
            login_token_id: None,
            redirect_target: None,
            callback_uri: stored.callback_uri.clone(),
            tester: stored.tester.clone(),
            requested_auth_context: stored.requested_auth_context.clone(),
            created_at_unix: stored.created_at_unix,
            expires_at_unix: stored.expires_at_unix,
            source_binding: stored.source_binding.clone(),
            saml_request: stored.saml_request.clone(),
            staged_authentication: None,
            candidate_test_result: Some(result.clone()),
        };
        let bytes = serde_json::to_vec(&tombstone)
            .map_err(|_| Error::internal("candidate test encode failed"))?;
        let proof_key = candidate_proof_key(context.cluster, context.tenant, connector, revision);
        let op = format!("okta-test:{}", random_hex(32)?);
        let event = AuditEvent::new(if context.tenant.is_empty(){"sso.connector.candidate_tested"}else{"okta.integration.candidate_tested"})
            .with("actor", tester)
            .with("cluster", context.cluster)
            .with("tenant", context.tenant)
            .with("integration", connector)
            .with("candidate_revision", revision.to_string())
            .with("passed", result.passed.to_string())
            .for_operation(&op, "candidate.verified");
        let proof = CandidateTestProof {
            cluster: context.cluster.into(),
            tenant: context.tenant.into(),
            enrollment_revision: context.enrollment_revision,
            release: event.release_ref(),
            connector: connector.to_owned(),
            revision,
            tester: tester.to_owned(),
            passed: result.passed,
            role_policy_digest: context.role_policy_digest,
            material_digest: verifier.material_digest(),
        };
        let proof_bytes = serde_json::to_vec(&proof)
            .map_err(|_| Error::internal("candidate proof encode failed"))?;
        let expires = UNIX_EPOCH + Duration::from_secs(stored.expires_at_unix);
        let audit = context.audit;
        verifier.authority.checks
            .commit(|mut checks| async move {
                checks.push(Condition::Revision {
                    key: key.clone(),
                    revision: item.revision,
                });
                // Re-testing replaces the old verdict (including a previous pass).
                // The transaction guard still admits at most one consume per test.
                audit.commit(
                    AuditIntent::new(event, checks.clone(), Some(expires)),
                    Batch {
                        operation_id: format!("{op}:state"),
                        checks,
                        writes: vec![
                            Mutation::Put(Item::new(key, bytes).with_expiry(expires)),
                            Mutation::Put(Item::new(proof_key, proof_bytes).with_expiry(expires)),
                        ],
                    },
                ).await?;
                Ok(())
            })
            .await?;
        Ok(CandidateDiagnostic {
            result,
            effective_roles,
            explanation,
        })
    }
}

fn transaction_key(raw_state: &str) -> String {
    let state_hash = digest(&SHA256, raw_state.as_bytes());
    format!("{TRANSACTION_PREFIX}{}", hex::encode(state_hash.as_ref()))
}
fn candidate_proof_key(cluster: &str, tenant: &str, connector: &str, revision: u64) -> String {
    format!("/sso/candidate-proofs/{}/{}/{}/{revision}",
        hex::encode(cluster), hex::encode(tenant), hex::encode(connector))
}

pub async fn load_candidate_test_proof(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    tenant: &str,
    connector: &str,
    revision: u64,
) -> Result<(CandidateTestProof, Condition)> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::access_denied("candidate audit authority mismatch"));
    }
    let item = backend
        .get(&candidate_proof_key(cluster, tenant, connector, revision))
        .await
        .map_err(|_| Error::access_denied("candidate test proof is unavailable"))?;
    let proof: CandidateTestProof = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("candidate test proof is invalid"))?;
    if proof.cluster != cluster || proof.tenant != tenant || proof.connector != connector
        || proof.revision != revision || !proof.passed || proof.release.phase != "candidate.verified"
        || item.expires.is_none_or(|deadline| deadline <= SystemTime::now())
        || audit.check_release(&proof.release).await?.committed_revision != item.revision
    {
        return Err(Error::access_denied("candidate test proof does not match"));
    }
    Ok((proof, Condition::Revision { key: item.key, revision: item.revision }))
}
pub async fn load_candidate_test_proof_for(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    tenant: &str,
    connector: &str,
    revision: u64,
    tester: &str,
) -> Result<(CandidateTestProof, Condition)> {
    let (proof, condition) =
        load_candidate_test_proof(backend, audit, cluster, tenant, connector, revision).await?;
    if proof.tester != tester {
        return Err(Error::access_denied("candidate proof actor mismatch"));
    }
    Ok((proof, condition))
}

fn stage_key(handle: &str) -> String {
    let hash = digest(&SHA256, handle.as_bytes());
    format!("{STAGE_PREFIX}{}", hex::encode(hash.as_ref()))
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut value = vec![0_u8; bytes];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| Error::internal("login transaction random generation failed"))?;
    Ok(hex::encode(value))
}

fn unix_seconds(time: SystemTime) -> Result<u64> {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::bad_parameter("login transaction time predates epoch"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    fn input() -> NewLoginTransaction {
        NewLoginTransaction {
            purpose: TransactionPurpose::Login,
            connector: "okta".to_string(),
            revision: 7,
            login_token_id: None,
            tester: None,
            protocol: LoginProtocol::Oidc,
            redirect_target: Some("/web/admin".to_string()),
            requested_auth_context: RequestedAuthContext {
                values: vec!["mfa".to_string()],
            },
            source_binding: "binding-a".to_string(),
        }
    }

    #[test]
    fn mapping_explanation_is_sanitized_and_backward_compatible() -> TestResult {
        let explanation = mapping_explanation_for_error(
            ProviderErrorCategory::Mapping,
            "SAML attribute was ambiguous, malformed or exceeded bounds",
        )
        .ok_or("mapping explanation missing")?;
        assert_eq!(explanation.outcome, MappingOutcome::Rejected);
        let value = serde_json::to_value(CandidateDiagnostic {
            result: CandidateTestResult {
                passed: false,
                category: Some(ProviderErrorCategory::Mapping),
            },
            effective_roles: Vec::new(),
            explanation: Some(explanation),
        })?;
        assert!(!value.to_string().contains("SAML attribute"));
        let old = serde_json::json!({
            "passed": true,
            "category": null,
            "effective_roles": ["viewer"]
        });
        let decoded: CandidateDiagnostic = serde_json::from_value(old)?;
        assert!(decoded.explanation.is_none());
        Ok(())
    }


    #[tokio::test]
    async fn production_consume_rejects_candidate_transaction() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let store = LoginTransactionStore::new(backend, Duration::from_secs(60));
        let mut candidate = input();
        candidate.purpose = TransactionPurpose::CandidateTest;
        candidate.tester = Some("operator".to_string());
        candidate.redirect_target = None;
        let created = store.create(candidate).await?;
        assert!(store
            .consume(&created.state, "okta", 7, "binding-a")
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn candidate_cannot_start_device_release_or_continue_to_a_login_target() -> TestResult {
        let store = LoginTransactionStore::new(MemoryBackend::new(), Duration::from_secs(60));
        for (token, redirect, tester) in [
            (Some("device-id"), None, Some("operator")),
            (None, Some("/web/admin"), Some("operator")),
            (None, None, None),
            (None, None, Some(" ")),
        ] {
            let candidate = NewLoginTransaction {
                purpose: TransactionPurpose::CandidateTest,
                login_token_id: token.map(str::to_owned),
                redirect_target: redirect.map(str::to_owned),
                tester: tester.map(str::to_owned),
                ..input()
            };
            assert!(matches!(store.create(candidate).await, Err(Error::BadParameter(_))));
        }
        Ok(())
    }

    #[tokio::test]
    async fn state_is_hashed_and_consumed_once() -> TestResult {
        let backend = MemoryBackend::new();
        let backend_dyn: Arc<dyn Backend> = backend.clone();
        let store = LoginTransactionStore::new(backend_dyn, Duration::from_secs(60));
        let created = store.create(input()).await?;
        let persisted = backend
            .get_range(TRANSACTION_PREFIX, "/sso/login-transactions0", 0)
            .await?;
        assert_eq!(persisted.len(), 1);
        let persisted_text = String::from_utf8_lossy(&persisted[0].value);
        assert!(!persisted[0].key.contains(&created.state));
        assert!(!persisted_text.contains(&created.state));
        let consumed = store
            .consume(&created.state, "okta", 7, "binding-a")
            .await?;
        assert_eq!(consumed.source_binding, "binding-a");
        let persisted = backend
            .get_range(TRANSACTION_PREFIX, "/sso/login-transactions0", 0)
            .await?;
        let tombstone = String::from_utf8_lossy(&persisted[0].value);
        assert!(!tombstone.contains(&consumed.nonce));
        assert!(!tombstone.contains(&consumed.pkce_verifier));
        assert!(matches!(consumed.authority, Condition::Revision { .. }));
        assert!(store
            .consume(&created.state, "okta", 7, "binding-a")
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn callback_selection_survives_replica_and_is_pinned_on_consume() -> TestResult {
        let backend = MemoryBackend::new();
        let first = LoginTransactionStore::new(backend.clone(), Duration::from_secs(60));
        let second = LoginTransactionStore::new(backend, Duration::from_secs(60));
        let created = first.create(input()).await?;
        first
            .attach_callback_uri(
                &created.state,
                "https://proxy.example/web/sso/okta/callback".to_string(),
            )
            .await?;
        let consumed = second.consume(&created.state, "okta", 7, "binding-a").await?;
        assert_eq!(
            consumed.callback_uri.as_deref(),
            Some("https://proxy.example/web/sso/okta/callback")
        );
        Ok(())
    }

    #[tokio::test]
    async fn expiry_and_binding_mismatches_are_denied() -> TestResult {
        let backend_dyn: Arc<dyn Backend> = MemoryBackend::new();
        let store = LoginTransactionStore::new(backend_dyn, Duration::from_secs(600));
        // Keep backend TTL live; advance only the protocol clock to test consume-by itself.
        let now = SystemTime::now();
        let created = store.create_at(input(), now).await?;
        assert!(store
            .consume_at(&created.state, "other", 7, "binding-a", now)
            .await
            .is_err());
        assert!(store
            .consume_at(&created.state, "okta", 8, "binding-a", now)
            .await
            .is_err());
        assert!(store
            .consume_at(&created.state, "okta", 7, "wrong-binding", now)
            .await
            .is_err());
        assert!(store
            .consume_at(
                &created.state,
                "okta",
                7,
                "binding-a",
                now + Duration::from_secs(660)
            )
            .await
            .is_err());
        let late = store.create_at(input(), now).await?;
        let callback = now + Duration::from_secs(540);
        store.consume_at(&late.state, "okta", 7, "binding-a", callback).await?;
        assert!(store.consume_at(&late.state, "okta", 7, "binding-a", callback).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn saml_request_snapshot_survives_replica_store_and_consume() -> TestResult {
        let backend_dyn: Arc<dyn Backend> = MemoryBackend::new();
        let store = LoginTransactionStore::new(backend_dyn, Duration::from_secs(60));
        let mut saml_input = input();
        saml_input.protocol = LoginProtocol::Saml;
        let created = store.create(saml_input).await?;
        let mut request = SamlRequest {
            in_response_to: "_request-id".to_string(),
            peer_entity_id: "https://idp.example.test".to_string(),
            expected_binding: "post".to_string(),
            request_binding: Some("redirect".to_string()),
            acs_url: "https://sp.example.test/acs".to_string(),
            acs_binding: "post".to_string(),
            acs_index: None,
            acs_is_default: true,
            created_at_unix: None,
        };
        store
            .attach_saml_request(&created.state, request.clone())
            .await?;
        let consumed = store
            .consume(&created.state, "okta", 7, "binding-a")
            .await?;
        request.created_at_unix = Some(consumed.created_at_unix);
        assert_eq!(consumed.saml_request, Some(request));
        Ok(())
    }

    #[tokio::test]
    async fn only_a_consumed_saml_request_can_be_released_to_its_browser() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let a = LoginTransactionStore::new(backend.clone(), Duration::from_secs(60));
        let b = LoginTransactionStore::new(backend, Duration::from_secs(60));
        let mut pending = input();
        pending.protocol = LoginProtocol::Saml;
        let state = a.create(pending).await?.state;
        let evidence = crate::registry::Authentication {
            username: "fixture".into(),
            roles: vec!["reader".into()],
            traits: Default::default(),
            auth_context: Default::default(),
            connector: "okta".into(),
            mapping_explanation: None,
        };
        assert!(b.stage_saml_result(&state, evidence.clone()).await.is_err());
        b.consume_saml(&state, "okta", 7).await?;
        let handle = b.stage_saml_result(&state, evidence.clone()).await?;
        assert!(a.consume_saml(&state, "okta", 7).await.is_err());
        assert!(a.stage_saml_result(&state, evidence.clone()).await.is_err());
        assert!(a.take_staged_saml(&handle, "wrong-browser").await.is_err());
        assert_eq!(
            a.take_staged_saml(&handle, "binding-a")
                .await?
                .authentication,
            evidence
        );
        assert!(b.take_staged_saml(&handle, "binding-a").await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_consumers_have_one_winner() -> TestResult {
        let backend_dyn: Arc<dyn Backend> = MemoryBackend::new();
        let store = Arc::new(LoginTransactionStore::new(
            backend_dyn,
            Duration::from_secs(60),
        ));
        let created = store.create(input()).await?;
        let first_store = store.clone();
        let second_store = store.clone();
        let first_state = created.state.clone();
        let second_state = created.state;
        let (first, second) = tokio::join!(
            first_store.consume(&first_state, "okta", 7, "binding-a"),
            second_store.consume(&second_state, "okta", 7, "binding-a")
        );
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        Ok(())
    }
}
