//! Backend-backed WebAuthn credential and ceremony management.
use crate::{verify_assertion, AssertionResponse, Challenge, Credential, UserVerification};
use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const CHALLENGE_TTL: Duration = Duration::from_secs(120);

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('\0')
}
fn validate_component(value: &str) -> Result<()> {
    if safe_component(value) {
        Ok(())
    } else {
        Err(Error::bad_parameter("unsafe WebAuthn key component"))
    }
}
fn cred_prefix(user: &str) -> String {
    format!("/webauthn/credentials/{user}/")
}
fn cred_key(user: &str, id: &str) -> String {
    format!("{}{id}", cred_prefix(user))
}
fn cred_prefix_end(user: &str) -> String {
    format!("/webauthn/credentials/{user}0")
}
fn challenge_key(user: &str, id: &str) -> String {
    format!("/webauthn/challenges/{user}/{id}")
}
fn result_key(operation: &str) -> String {
    format!("/webauthn/ceremonies/{operation}")
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CredId {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ceremony {
    pub operation_id: String,
    pub request_binding: String,
    pub expires_at: SystemTime,
    pub checks: Vec<Condition>,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CeremonyReceipt {
    pub expires_at: SystemTime,
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DurableResult {
    user: String,
    challenge_id: String,
    request_hash: String,
    receipt: CeremonyReceipt,
}

#[async_trait]
pub trait Manager: Send + Sync {
    async fn store_credential_audited(
        &self,
        username: &str,
        credential: Credential,
        audit: Arc<dyn Log>,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<()>;
    async fn store_credential(&self, username: &str, credential: Credential) -> Result<()>;
    async fn list_credentials(&self, username: &str) -> Result<Vec<Credential>>;
    async fn credential_ids(&self, username: &str) -> Result<Vec<CredId>>;
    async fn delete_credential(&self, username: &str, cred_id: &str) -> Result<()>;
    async fn has_credentials(&self, username: &str) -> Result<bool>;
    async fn new_challenge(&self, username: &str) -> Result<Challenge>;
    async fn verify_and_consume(
        &self,
        username: &str,
        challenge_id: &str,
        response: AssertionResponse,
        ceremony: Ceremony,
    ) -> Result<CeremonyReceipt>;
}

pub struct BackendManager {
    backend: Arc<dyn Backend>,
    rp_id: String,
    audit: Arc<dyn Log>,
    user_verification: UserVerification,
    rng: SystemRandom,
}
impl BackendManager {
    pub fn new(
        backend: Arc<dyn Backend>,
        rp_id: impl Into<String>,
        audit: Arc<dyn Log>,
        user_verification: UserVerification,
    ) -> Self {
        Self {
            backend,
            rp_id: rp_id.into(),
            audit,
            user_verification,
            rng: SystemRandom::new(),
        }
    }
    fn random_hex(&self, len: usize) -> Result<String> {
        let mut bytes = vec![0u8; len];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| Error::internal("rng failure"))?;
        Ok(hex::encode(bytes))
    }
}

#[async_trait]
impl Manager for BackendManager {
    async fn store_credential_audited(
        &self,
        username: &str,
        credential: Credential,
        audit: Arc<dyn Log>,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        validate_component(username)?;
        validate_component(&credential.id)?;
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::internal(
                "audit backend is not bound to WebAuthn backend",
            ));
        }
        let value = serde_json::to_vec(&credential)
            .map_err(|e| Error::internal(format!("credential encode: {e}")))?;
        let batch = Batch {
            operation_id: format!("webauthn:credential:{operation_id}"),
            checks: vec![],
            writes: vec![Mutation::Put(Item::new(
                cred_key(username, &credential.id),
                value,
            ))],
        };
        let event = AuditEvent::new("webauthn.credential_registered")
            .for_operation(format!("webauthn:credential:{operation_id}"), "registered")
            .with("username", username)
            .with("credential_id", &credential.id);
        audit
            .commit(AuditIntent::new(event, checks, None), batch)
            .await
            .map(|_| ())
    }
    async fn store_credential(&self, username: &str, credential: Credential) -> Result<()> {
        validate_component(username)?;
        validate_component(&credential.id)?;
        let value = serde_json::to_vec(&credential)
            .map_err(|e| Error::internal(format!("credential encode: {e}")))?;
        self.backend
            .put(Item::new(cred_key(username, &credential.id), value))
            .await
            .map(|_| ())
    }
    async fn list_credentials(&self, username: &str) -> Result<Vec<Credential>> {
        validate_component(username)?;
        let items = self
            .backend
            .get_range(&cred_prefix(username), &cred_prefix_end(username), 0)
            .await?;
        items
            .into_iter()
            .map(|i| {
                serde_json::from_slice(&i.value)
                    .map_err(|e| Error::internal(format!("credential decode: {e}")))
            })
            .collect()
    }
    async fn credential_ids(&self, username: &str) -> Result<Vec<CredId>> {
        Ok(self
            .list_credentials(username)
            .await?
            .into_iter()
            .map(|c| CredId {
                id: c.id,
                name: c.name,
            })
            .collect())
    }
    async fn delete_credential(&self, username: &str, id: &str) -> Result<()> {
        validate_component(username)?;
        validate_component(id)?;
        match self.backend.delete(&cred_key(username, id)).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
    async fn has_credentials(&self, username: &str) -> Result<bool> {
        Ok(!self.list_credentials(username).await?.is_empty())
    }
    async fn new_challenge(&self, username: &str) -> Result<Challenge> {
        validate_component(username)?;
        let challenge = Challenge {
            id: self.random_hex(16)?,
            challenge: {
                let mut b = vec![0u8; 32];
                self.rng
                    .fill(&mut b)
                    .map_err(|_| Error::internal("rng failure"))?;
                b
            },
            username: username.to_string(),
            expires_at: SystemTime::now() + CHALLENGE_TTL,
            user_verification: self.user_verification,
        };
        let value = serde_json::to_vec(&challenge)
            .map_err(|e| Error::internal(format!("challenge encode: {e}")))?;
        self.backend
            .put(
                Item::new(challenge_key(username, &challenge.id), value)
                    .with_expiry(challenge.expires_at),
            )
            .await
            .map(|_| challenge)
    }
    async fn verify_and_consume(
        &self,
        username: &str,
        challenge_id: &str,
        response: AssertionResponse,
        ceremony: Ceremony,
    ) -> Result<CeremonyReceipt> {
        validate_component(username)?;
        validate_component(challenge_id)?;
        validate_component(&response.credential_id)?;
        validate_component(&ceremony.operation_id)?;
        if ceremony.request_binding.is_empty() {
            return Err(Error::bad_parameter("invalid ceremony binding"));
        }
        if !self.audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::internal(
                "audit backend is not bound to WebAuthn backend",
            ));
        }
        // The authenticated request is immutable; a retry's newly computed wall-clock deadline
        // is not. Retain the first committed deadline rather than hashing or extending it.
        struct HashWriter(ring::digest::Context);
        impl std::io::Write for HashWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut hash = HashWriter(ring::digest::Context::new(&ring::digest::SHA256));
        serde_json::to_writer(
            &mut hash,
            &(
                username,
                challenge_id,
                &response,
                &ceremony.request_binding,
                &self.rp_id,
                self.user_verification,
            ),
        )
        .map_err(|e| Error::internal(format!("ceremony hash: {e}")))?;
        let request_hash = hex::encode(hash.0.finish().as_ref());
        let rkey = result_key(&ceremony.operation_id);
        match self.backend.get(&rkey).await {
            Ok(item) => {
                let prior: DurableResult = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("ceremony result decode: {e}")))?;
                if prior.user != username
                    || prior.challenge_id != challenge_id
                    || prior.request_hash != request_hash
                    || SystemTime::now() >= prior.receipt.expires_at
                    || prior.receipt.expires_at > ceremony.expires_at
                {
                    return Err(Error::access_denied("ceremony replay denied"));
                }
                // Reconciliation proves the old result, not permission to ignore a new lock.
                self.backend.watermark(&ceremony.checks).await?;
                return Ok(prior.receipt);
            }
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }

        let ckey = challenge_key(username, challenge_id);
        let ch_item = self.backend.get(&ckey).await.map_err(|error| match error {
            Error::NotFound(_) => Error::access_denied("unknown or expired challenge"),
            other => other,
        })?;
        let challenge: Challenge = serde_json::from_slice(&ch_item.value)
            .map_err(|e| Error::internal(format!("challenge decode: {e}")))?;
        if challenge.username != username
            || challenge.id != challenge_id
            || SystemTime::now() >= challenge.expires_at
        {
            return Err(Error::access_denied("unknown or expired challenge"));
        }
        let ckey_cred = cred_key(username, &response.credential_id);
        let mut cred_item = self
            .backend
            .get(&ckey_cred)
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::access_denied("unknown credential"),
                other => other,
            })?;
        let mut credential: Credential = serde_json::from_slice(&cred_item.value)
            .map_err(|e| Error::internal(format!("credential decode: {e}")))?;
        if credential.id != response.credential_id {
            return Err(Error::access_denied("credential mismatch"));
        }
        let policy = if self.user_verification == UserVerification::Required {
            UserVerification::Required
        } else {
            challenge.user_verification
        };
        credential.sign_count = verify_assertion(
            &credential,
            &challenge.challenge,
            &self.rp_id,
            &response,
            policy,
        )?;
        if SystemTime::now() >= ceremony.expires_at {
            return Err(Error::access_denied("ceremony expired"));
        }
        // The two-minute assertion window ends at commit. It is not the credential lifetime.
        let receipt = CeremonyReceipt {
            expires_at: ceremony.expires_at,
        };
        let durable = DurableResult {
            user: username.to_string(),
            challenge_id: challenge_id.to_string(),
            request_hash: request_hash.clone(),
            receipt: receipt.clone(),
        };
        let result_item = Item::new(
            rkey.clone(),
            serde_json::to_vec(&durable)
                .map_err(|e| Error::internal(format!("result encode: {e}")))?,
        )
        .with_expiry(receipt.expires_at);
        let mut checks = ceremony.checks;
        checks.extend([
            Condition::Revision {
                key: ckey.clone(),
                revision: ch_item.revision.clone(),
            },
            Condition::Revision {
                key: ckey_cred,
                revision: cred_item.revision.clone(),
            },
            Condition::Absent { key: rkey },
        ]);
        cred_item.value = serde_json::to_vec(&credential)
            .map_err(|e| Error::internal(format!("credential encode: {e}")))?;
        let operation_id = format!("webauthn:ceremony:{}", ceremony.operation_id);
        let batch = Batch {
            operation_id: operation_id.clone(),
            checks: Vec::new(),
            writes: vec![
                Mutation::Put(cred_item),
                Mutation::Delete {
                    key: ckey,
                    expected_revision: Some(ch_item.revision),
                },
                Mutation::Put(result_item),
            ],
        };
        let event = AuditEvent::new("webauthn.ceremony.accepted")
            .for_operation(operation_id, "accepted")
            .with("username", username)
            .with("challenge_id", challenge_id)
            .with("credential_id", &response.credential_id)
            .with("rp_id", &self.rp_id)
            .with("request_hash", &request_hash);
        self.audit
            .commit(
                AuditIntent::new(event, checks, Some(receipt.expires_at)),
                batch,
            )
            .await
            .map_err(|error| match error {
                Error::AlreadyExists(_) | Error::AccessDenied(_) => {
                    Error::access_denied("ceremony replay denied")
                }
                other => other,
            })?;
        Ok(receipt)
    }
}
