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
use pw_audit::{AuditIntent, AuditReceipt, BackendLog, Log};
use pw_backend::{Backend, Batch, Item, Mutation};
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
    #[serde(default)]
    pub audit_operation_id: Option<String>,
    #[serde(default)]
    pub audit_phase: Option<String>,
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
    pub async fn mint_audited(
        &self,
        secret: &str,
        mut record: NodeTokenRecord,
        audit: Arc<dyn Log>,
        mut intent: AuditIntent,
        mut writes: Vec<Mutation>,
    ) -> Result<AuditReceipt> {
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is bound to a different backend",
            ));
        }
        let key = node_token_key(secret);
        let expires_at = record
            .expires_at_unix
            .map(|seconds| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds));
        // The token row and release intent must expire no later than the token's own deadline.
        if let Some(token_expiry) = expires_at {
            intent.expires = Some(match intent.expires {
                Some(existing) if existing <= token_expiry => existing,
                _ => token_expiry,
            });
        }
        record.audit_operation_id = Some(intent.event.operation_id.clone());
        record.audit_phase = Some(intent.event.phase.clone());
        let value = serde_json::to_vec(&record)
            .map_err(|e| Error::internal(format!("node token encode: {e}")))?;
        let mut token = Item::new(key.clone(), value);
        token.expires = expires_at;
        writes.insert(0, Mutation::Put(token));
        let mut checks = intent.checks.clone();
        checks.push(pw_backend::Condition::Absent { key });
        let batch = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks,
            writes,
        };
        audit.commit(intent, batch).await
    }
    /// Purely inspect and authorize a token without consuming it.
    pub async fn inspect(
        &self,
        ctx: &crate::JoinCtx,
        now: SystemTime,
    ) -> Result<(NodeTokenRecord, String)> {
        ctx.validate()?;
        let key = node_token_key(&ctx.token);
        let item = self.backend.get(&key).await.map_err(|error| match error {
            Error::NotFound(_) => Error::access_denied("invalid join token"),
            other => other,
        })?;
        let record: NodeTokenRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("node token decode: {e}")))?;
        let operation_id = record
            .audit_operation_id
            .as_deref()
            .ok_or_else(|| Error::access_denied("token release not authorized"))?;
        let phase = record
            .audit_phase
            .as_deref()
            .ok_or_else(|| Error::access_denied("token release not authorized"))?;
        let release = BackendLog::new(self.backend.clone())
            .check_release(&pw_audit::ReleaseRef {
                operation_id: operation_id.into(),
                phase: phase.into(),
            })
            .await?;
        if release.operation_id != operation_id
            || release.phase != phase
            || release.committed_revision != item.revision
        {
            return Err(Error::access_denied("token release revision changed"));
        }
        if record
            .expires_at_unix
            .is_some_and(|exp| unix_secs(now) >= exp)
        {
            return Err(Error::access_denied("token_expired"));
        }
        if record.kind != TokenKind::Node {
            return Err(Error::access_denied("dynamic token kind not allowed"));
        }
        crate::validate_token_target(
            &ctx.target,
            record.kind,
            &record.allowed_node_names,
            &record.allowed_bot_names,
        )?;
        Ok((record, item.revision))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{JoinCtx, JoinOperationStore, TokenValidator, Validator};
    use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;
    use std::time::Duration;
    fn secret_safe_operation_id(prefix: &str, secret: &str) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
        format!("{prefix}-{}", hex::encode(digest.as_ref()))
    }

    async fn consume_fixture(
        store: &NodeTokenStore,
        secret: &str,
        target: crate::JoinTarget,
        now: SystemTime,
    ) -> Result<NodeTokenRecord> {
        let backend = store.backend.clone();
        let validator = TokenValidator::new(Vec::new(), backend.clone()).with_dynamic(true);
        let ctx = JoinCtx {
            token: secret.into(),
            method: crate::JoinMethod::Token,
            target,
        };
        let (record, _) = store.inspect(&ctx, now).await?;
        let prepared = validator.prepare(&ctx).await?;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_OPERATION: AtomicU64 = AtomicU64::new(1);
        let operation_id = format!(
            "node-token-test-{}",
            NEXT_OPERATION.fetch_add(1, Ordering::Relaxed)
        );
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let operations = JoinOperationStore::new(backend, audit)?;
        let operation = operations
            .begin(&operation_id, &ctx, prepared, Duration::from_secs(3600))
            .await?;
        operations.consume(&operation).await?;
        Ok(record)
    }

    async fn mint_fixture(
        store: &NodeTokenStore,
        secret: &str,
        record: NodeTokenRecord,
    ) -> TestResult {
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(store.backend.clone()));
        let event = AuditEvent::new("test.node_token").for_operation(
            secret_safe_operation_id("test-node-token", secret),
            "commit",
        );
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

    fn rec(roles: &[&str]) -> NodeTokenRecord {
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
    async fn multi_use_token_allows_repeated_consume_until_expiry() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        let mut r = rec(&["node"]);
        r.multi_use = true;
        mint_fixture(&store, "shared", r).await?;
        // Repeated registrations with the same token both succeed (Requirement 13.4).
        assert!(consume_fixture(
            &store,
            "shared",
            crate::JoinTarget::Node("node-a".into()),
            SystemTime::now()
        )
        .await
        .is_ok());
        assert!(consume_fixture(
            &store,
            "shared",
            crate::JoinTarget::Node("node-b".into()),
            SystemTime::now()
        )
        .await
        .is_ok());

        // An expired multi-use token is still denied.
        let mut r2 = rec(&["node"]);
        r2.multi_use = true;
        let expiry = SystemTime::now() + Duration::from_secs(60);
        r2.expires_at_unix = Some(unix_secs(expiry));
        mint_fixture(&store, "expired-multi", r2).await?;
        assert!(consume_fixture(
            &store,
            "expired-multi",
            crate::JoinTarget::Node("node".into()),
            expiry + Duration::from_secs(1)
        )
        .await
        .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn mint_then_consume_returns_record() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        mint_fixture(&store, "s3cret", rec(&["node", "app"])).await?;
        let got = consume_fixture(
            &store,
            "s3cret",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await?;
        assert_eq!(got.roles, vec!["node", "app"]);
        assert_eq!(got.kind, TokenKind::Node);
        Ok(())
    }

    #[tokio::test]
    async fn single_use_second_consume_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        mint_fixture(&store, "once", rec(&["node"])).await?;
        consume_fixture(
            &store,
            "once",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await?;
        let result = consume_fixture(
            &store,
            "once",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await;
        // Second consume sees the record gone (treated as unknown token).
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn unknown_token_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend);
        let result = consume_fixture(
            &store,
            "nope",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await;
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
        let expiry = SystemTime::now() + Duration::from_secs(60);
        r.expires_at_unix = Some(unix_secs(expiry));
        mint_fixture(&store, "old", r).await?;
        let result = consume_fixture(
            &store,
            "old",
            crate::JoinTarget::Node("node".into()),
            expiry + Duration::from_secs(1),
        )
        .await;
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
        mint_fixture(&store, "bound", r).await?;

        // Wrong name is rejected...
        let result = consume_fixture(
            &store,
            "bound",
            crate::JoinTarget::Relay("relay-2".into()),
            SystemTime::now(),
        )
        .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        // ...and the token is still usable with the correct name (it was not consumed).
        let got = consume_fixture(
            &store,
            "bound",
            crate::JoinTarget::Relay("relay-1".into()),
            SystemTime::now(),
        )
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
        mint_fixture(&s1, "once", rec(&["node"])).await?;
        consume_fixture(
            &s1,
            "once",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await?;
        let s2 = NodeTokenStore::new(backend);
        let result = consume_fixture(
            &s2,
            "once",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn secret_plaintext_is_never_stored() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend.clone());
        let secret = "super-secret-value";
        mint_fixture(&store, secret, rec(&["node"])).await?;
        // The key is the hash (not the secret), and the stored value carries no plaintext.
        let items = backend
            .get_range(NODE_TOKEN_PREFIX, "/node_join_tokens0", 0)
            .await?;
        assert_eq!(items.len(), 1);
        assert!(!items[0].key.contains(secret));
        assert!(!String::from_utf8_lossy(&items[0].value).contains(secret));
        Ok(())
    }

    #[tokio::test]
    async fn replaced_record_cannot_use_old_release_receipt() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend.clone());
        mint_fixture(&store, "replace", rec(&["old"])).await?;
        let mut replacement = rec(&["new"]);
        replacement.audit_operation_id =
            Some(secret_safe_operation_id("test-node-token", "replace"));
        replacement.audit_phase = Some("commit".into());
        backend
            .put(Item::new(
                node_token_key("replace"),
                serde_json::to_vec(&replacement)?,
            ))
            .await?;
        let result = consume_fixture(
            &store,
            "replace",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn mint_rejects_cross_backend_audit() -> TestResult {
        let token_backend = MemoryBackend::new();
        let audit_backend = MemoryBackend::new();
        let store = NodeTokenStore::new(token_backend);
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(audit_backend));
        let event = AuditEvent::new("test.node_token").for_operation("cross-backend", "commit");
        let result = store
            .mint_audited(
                "cross",
                rec(&["node"]),
                audit,
                AuditIntent::new(event, Vec::new(), None),
                Vec::new(),
            )
            .await;
        assert!(matches!(result, Err(Error::BadParameter(_))));
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_mint_does_not_replace_authority() -> TestResult {
        let backend = MemoryBackend::new();
        let store = NodeTokenStore::new(backend.clone());
        mint_fixture(&store, "duplicate", rec(&["first"])).await?;
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        let event = AuditEvent::new("test.node_token").for_operation("duplicate-second", "commit");
        let result = store
            .mint_audited(
                "duplicate",
                rec(&["second"]),
                audit,
                AuditIntent::new(event, Vec::new(), None),
                Vec::new(),
            )
            .await;
        assert!(matches!(result, Err(Error::AlreadyExists(_))));
        let result = consume_fixture(
            &store,
            "duplicate",
            crate::JoinTarget::Node("node".into()),
            SystemTime::now(),
        )
        .await?;
        assert_eq!(result.roles, vec!["first"]);
        Ok(())
    }
}
