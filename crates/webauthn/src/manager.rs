//! Backend-backed WebAuthn credential/challenge storage and assertion verification
//! (design.md §3.9; Requirement 15).
//!
//! Credentials are admin-registered at `/webauthn/credentials/<user>/<cred_id>` (no TTL); challenges
//! live at `/webauthn/challenges/<user>/<id>` with a 2-minute TTL and are consumed on a successful
//! assertion. Verification delegates to [`crate::verify_assertion`] and then advances the stored sign
//! count.

use crate::{verify_assertion, AssertionResponse, Challenge, Credential};
use async_trait::async_trait;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const CHALLENGE_TTL: Duration = Duration::from_secs(120);

fn cred_prefix(user: &str) -> String {
    format!("/webauthn/credentials/{user}/")
}
fn cred_key(user: &str, cred_id: &str) -> String {
    format!("{}{cred_id}", cred_prefix(user))
}
fn cred_prefix_end(user: &str) -> String {
    format!("/webauthn/credentials/{user}0")
}
fn challenge_key(user: &str, id: &str) -> String {
    format!("/webauthn/challenges/{user}/{id}")
}

/// Credential id + device name only (no public key) — for the browser `allowCredentials` array.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CredId {
    pub id: String,
    pub name: String,
}

/// The WebAuthn management contract.
#[async_trait]
pub trait Manager: Send + Sync {
    async fn store_credential(&self, username: &str, credential: Credential) -> Result<()>;
    async fn list_credentials(&self, username: &str) -> Result<Vec<Credential>>;
    async fn credential_ids(&self, username: &str) -> Result<Vec<CredId>>;
    async fn delete_credential(&self, username: &str, cred_id: &str) -> Result<()>;
    async fn has_credentials(&self, username: &str) -> Result<bool>;
    async fn new_challenge(&self, username: &str) -> Result<Challenge>;
    async fn verify(
        &self,
        username: &str,
        challenge_id: &str,
        response: AssertionResponse,
    ) -> Result<()>;
}

/// Backend-backed [`Manager`].
pub struct BackendManager {
    backend: Arc<dyn Backend>,
    rp_id: String,
    rng: SystemRandom,
}

impl BackendManager {
    pub fn new(backend: Arc<dyn Backend>, rp_id: impl Into<String>) -> Self {
        BackendManager {
            backend,
            rp_id: rp_id.into(),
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
    async fn store_credential(&self, username: &str, credential: Credential) -> Result<()> {
        let value = serde_json::to_vec(&credential)
            .map_err(|e| Error::internal(format!("credential encode: {e}")))?;
        self.backend
            .put(Item::new(cred_key(username, &credential.id), value))
            .await?;
        Ok(())
    }

    async fn list_credentials(&self, username: &str) -> Result<Vec<Credential>> {
        let items = self
            .backend
            .get_range(&cred_prefix(username), &cred_prefix_end(username), 0)
            .await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let credential = serde_json::from_slice::<Credential>(&item.value)
                .map_err(|e| Error::internal(format!("credential decode: {e}")))?;
            out.push(credential);
        }
        Ok(out)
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

    async fn delete_credential(&self, username: &str, cred_id: &str) -> Result<()> {
        match self.backend.delete(&cred_key(username, cred_id)).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn has_credentials(&self, username: &str) -> Result<bool> {
        Ok(!self.list_credentials(username).await?.is_empty())
    }

    async fn new_challenge(&self, username: &str) -> Result<Challenge> {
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
        };
        let value = serde_json::to_vec(&challenge)
            .map_err(|e| Error::internal(format!("challenge encode: {e}")))?;
        let item = Item::new(challenge_key(username, &challenge.id), value)
            .with_expiry(challenge.expires_at);
        self.backend.put(item).await?;
        Ok(challenge)
    }

    async fn verify(
        &self,
        username: &str,
        challenge_id: &str,
        response: AssertionResponse,
    ) -> Result<()> {
        // Load and validate the challenge.
        let ch_item = self
            .backend
            .get(&challenge_key(username, challenge_id))
            .await
            .map_err(|_| Error::access_denied("unknown or expired challenge"))?;
        let challenge: Challenge = serde_json::from_slice(&ch_item.value)
            .map_err(|e| Error::internal(format!("challenge decode: {e}")))?;
        if SystemTime::now() >= challenge.expires_at {
            return Err(Error::access_denied("challenge expired"));
        }

        // Load the selected credential.
        let cred_item = self
            .backend
            .get(&cred_key(username, &response.credential_id))
            .await
            .map_err(|_| Error::access_denied("unknown credential"))?;
        let mut credential: Credential = serde_json::from_slice(&cred_item.value)
            .map_err(|e| Error::internal(format!("credential decode: {e}")))?;

        // Verify the assertion, then advance the sign count and consume the challenge.
        let new_count =
            verify_assertion(&credential, &challenge.challenge, &self.rp_id, &response)?;
        credential.sign_count = new_count;
        self.store_credential(username, credential).await?;
        self.backend
            .delete(&challenge_key(username, challenge_id))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    fn credential(id: &str) -> Credential {
        Credential {
            id: id.to_string(),
            public_key_cose: vec![1, 2, 3],
            sign_count: 0,
            name: "yubikey".to_string(),
        }
    }

    #[tokio::test]
    async fn store_list_credential_ids_has_delete() -> TestResult {
        let m = BackendManager::new(MemoryBackend::new(), "cluster.example.com");
        assert!(!m.has_credentials("alice").await?);

        m.store_credential("alice", credential("cred1")).await?;
        m.store_credential("alice", credential("cred2")).await?;
        assert!(m.has_credentials("alice").await?);
        assert_eq!(m.list_credentials("alice").await?.len(), 2);

        let ids = m.credential_ids("alice").await?;
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().any(|c| c.id == "cred1" && c.name == "yubikey"));

        m.delete_credential("alice", "cred1").await?;
        assert_eq!(m.list_credentials("alice").await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn new_challenge_is_stored_and_unique() -> TestResult {
        let m = BackendManager::new(MemoryBackend::new(), "cluster.example.com");
        let c1 = m.new_challenge("alice").await?;
        let c2 = m.new_challenge("alice").await?;
        assert_ne!(c1.id, c2.id);
        assert_eq!(c1.challenge.len(), 32);
        // Stored and retrievable.
        assert!(m.backend.get(&challenge_key("alice", &c1.id)).await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn verify_rejects_unknown_challenge() {
        let m = BackendManager::new(MemoryBackend::new(), "cluster.example.com");
        let resp = AssertionResponse {
            credential_id: "cred1".into(),
            authenticator_data: vec![0u8; 37],
            client_data_json: b"{}".to_vec(),
            signature: vec![],
        };
        assert!(matches!(
            m.verify("alice", "no-such-challenge", resp).await,
            Err(Error::AccessDenied(_))
        ));
    }
}
