//! Dynamic, backend-stored node-join tokens (specs/resources-console; Requirement 4).
//!
//! Unlike the static [`AllowedToken`](crate::AllowedToken) list (a fixed set configured at startup),
//! these are minted at runtime — one per relay an admin creates — with a chosen TTL and the roles to
//! grant. The secret is never persisted: the key is `sha256(secret)`, so the store cannot leak token
//! values, and lookup at join time is an O(1) hash probe rather than bcrypt-over-all.
//!
//! Living in their own keyspace (`/node_join_tokens/`), these are usable only by a node/relay/bot
//! join; a [`TokenKind`](crate::TokenKind) discriminator on the record keeps a `TrustedCluster` token
//! from ever satisfying a node join and vice-versa (mirrors the federation-token separation).

use crate::TokenKind;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

const NODE_TOKEN_PREFIX: &str = "/node_join_tokens/";

/// What a minted node token grants and constrains. The plaintext secret is *not* a field — the
/// SHA-256 of it is the backend key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTokenRecord {
    pub roles: Vec<String>,
    #[serde(default)]
    pub impersonate_roles: Vec<String>,
    #[serde(default)]
    pub allowed_node_names: Vec<String>,
    #[serde(default)]
    pub allowed_bot_names: Vec<String>,
    #[serde(default)]
    pub kind: TokenKind,
    /// Unix seconds; `None` means no expiry.
    pub expires_at_unix: Option<u64>,
    /// When true, the token may be consumed repeatedly until it expires (multiple resources may
    /// register with it). When false (default), it is single-use — the consuming delete is the atomic
    /// gate (Requirement 13.3-13.4).
    #[serde(default)]
    pub multi_use: bool,
}

fn node_token_key(secret: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
    format!("{NODE_TOKEN_PREFIX}{}", hex::encode(digest.as_ref()))
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Backend-backed, single-use node-join-token store.
pub struct NodeTokenStore {
    backend: Arc<dyn Backend>,
}

impl NodeTokenStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        NodeTokenStore { backend }
    }

    /// Persist a freshly-minted token secret keyed by its hash. The caller generates the random
    /// secret and shows it to the operator exactly once. Fails if the key already exists.
    pub async fn mint(&self, secret: &str, record: NodeTokenRecord) -> Result<()> {
        let value = serde_json::to_vec(&record)
            .map_err(|e| Error::internal(format!("node token encode: {e}")))?;
        self.backend
            .create(Item::new(node_token_key(secret), value))
            .await?;
        Ok(())
    }

    /// Validate and atomically consume a token (single-use), returning its grant.
    ///
    /// Name allowlists are checked **before** the consuming delete, so a join with a mismatched node
    /// or bot name is rejected without burning the token (matching the static validator's order).
    /// Expiry and unknown-token both deny; only a fully-valid join deletes the record.
    pub async fn consume(
        &self,
        secret: &str,
        node_name: Option<&str>,
        bot_name: Option<&str>,
        now: SystemTime,
    ) -> Result<NodeTokenRecord> {
        let key = node_token_key(secret);
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(_) => return Err(Error::access_denied("invalid join token")),
        };
        let record: NodeTokenRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("node token decode: {e}")))?;

        if let Some(exp) = record.expires_at_unix {
            if unix_secs(now) >= exp {
                // Expired: clean up before denying; a storage failure remains observable.
                match self.backend.delete(&key).await {
                    Ok(()) | Err(Error::NotFound(_)) => {}
                    Err(error) => {
                        return Err(Error::unavailable(format!(
                            "expired token cleanup: {error}"
                        )))
                    }
                }
                return Err(Error::access_denied("token_expired"));
            }
        }
        if !record.allowed_node_names.is_empty() {
            let node = node_name.unwrap_or("");
            if !record.allowed_node_names.iter().any(|n| n == node) {
                return Err(Error::access_denied("node_name_not_allowed"));
            }
        }
        if !record.allowed_bot_names.is_empty() {
            let bot = bot_name.unwrap_or("");
            if !record.allowed_bot_names.iter().any(|n| n == bot) {
                return Err(Error::access_denied("bot_name_not_allowed"));
            }
        }

        // Multi-use: valid for repeated registrations until expiry — do not consume (Requirement
        // 13.4). Single-use: the delete is the atomic gate; a concurrent consumer that loses the race
        // sees NotFound and is rejected.
        if !record.multi_use {
            self.backend
                .delete(&key)
                .await
                .map_err(|_| Error::access_denied("token_already_used"))?;
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;
    use std::time::Duration;

    fn rec(roles: &[&str]) -> NodeTokenRecord {
        NodeTokenRecord {
            roles: roles.iter().map(|s| s.to_string()).collect(),
            impersonate_roles: Vec::new(),
            allowed_node_names: Vec::new(),
            allowed_bot_names: Vec::new(),
            kind: TokenKind::Node,
            expires_at_unix: None,
            multi_use: false,
        }
    }

    #[tokio::test]
    async fn multi_use_token_allows_repeated_consume_until_expiry() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        let mut r = rec(&["node"]);
        r.multi_use = true;
        store.mint("shared", r).await?;
        // Repeated registrations with the same token both succeed (Requirement 13.4).
        assert!(store
            .consume("shared", None, None, SystemTime::now())
            .await
            .is_ok());
        assert!(store
            .consume("shared", None, None, SystemTime::now())
            .await
            .is_ok());

        // An expired multi-use token is still denied.
        let mut r2 = rec(&["node"]);
        r2.multi_use = true;
        r2.expires_at_unix = Some(unix_secs(SystemTime::now() - Duration::from_secs(5)));
        store.mint("expired-multi", r2).await?;
        assert!(store
            .consume("expired-multi", None, None, SystemTime::now())
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn mint_then_consume_returns_record() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        store.mint("s3cret", rec(&["node", "app"])).await?;
        let got = store
            .consume("s3cret", None, None, SystemTime::now())
            .await?;
        assert_eq!(got.roles, vec!["node", "app"]);
        assert_eq!(got.kind, TokenKind::Node);
        Ok(())
    }

    #[tokio::test]
    async fn single_use_second_consume_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        store.mint("once", rec(&["node"])).await?;
        store.consume("once", None, None, SystemTime::now()).await?;
        let result = store.consume("once", None, None, SystemTime::now()).await;
        // Second consume sees the record gone (treated as unknown token).
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn unknown_token_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        let result = store.consume("nope", None, None, SystemTime::now()).await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: invalid join token")
        );
        Ok(())
    }

    #[tokio::test]
    async fn expired_token_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        let mut r = rec(&["node"]);
        r.expires_at_unix = Some(unix_secs(SystemTime::now() - Duration::from_secs(10)));
        store.mint("old", r).await?;
        let result = store.consume("old", None, None, SystemTime::now()).await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: token_expired")
        );
        Ok(())
    }

    #[tokio::test]
    async fn node_name_mismatch_does_not_burn_token() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        let mut r = rec(&["node"]);
        r.allowed_node_names = vec!["relay-1".into()];
        store.mint("bound", r).await?;

        // Wrong name is rejected...
        let result = store
            .consume("bound", Some("relay-2"), None, SystemTime::now())
            .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: node_name_not_allowed")
        );
        // ...and the token is still usable with the correct name (it was not consumed).
        let got = store
            .consume("bound", Some("relay-1"), None, SystemTime::now())
            .await?;
        assert_eq!(got.allowed_node_names, vec!["relay-1"]);
        Ok(())
    }

    #[tokio::test]
    async fn consumed_token_stays_consumed_across_restart() -> TestResult {
        // The consumed marker is the absence of the record in the backend, so a fresh store over the
        // same backend still rejects the reused token.
        let backend = MemoryBackend::new();
        let s1 = NodeTokenStore::new(backend.clone());
        s1.mint("once", rec(&["node"])).await?;
        s1.consume("once", None, None, SystemTime::now()).await?;
        let s2 = NodeTokenStore::new(backend);
        let result = s2.consume("once", None, None, SystemTime::now()).await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn secret_plaintext_is_never_stored() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend.clone());
        let secret = "super-secret-value";
        store.mint(secret, rec(&["node"])).await?;
        // The key is the hash (not the secret), and the stored value carries no plaintext.
        let items = backend
            .get_range(NODE_TOKEN_PREFIX, "/node_join_tokens0", 0)
            .await?;
        assert_eq!(items.len(), 1);
        assert!(!items[0].key.contains(secret));
        assert!(!String::from_utf8_lossy(&items[0].value).contains(secret));
        Ok(())
    }
}
