//! Join-token validation and per-IP rate limiting (design.md §3.5; Requirement 5).
//!
//! Validation order is timing-conscious: bcrypt is run against **every** configured token (no
//! early break) so the work is constant regardless of which token matched or whether any did.
//! After a match is identified, expiry, name allowlists, and single-use consumption are checked.
//! Single-use is enforced by the backend's atomic `create`, so a consumed token stays consumed
//! across process restarts (Requirement 5.2-3) with no in-memory bookkeeping.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod k8s;
mod node_tokens;
mod ratelimit;

pub use k8s::{K8sGrant, K8sJoinToken};
pub use node_tokens::{NodeTokenRecord, NodeTokenStore};
pub use ratelimit::RateLimiter;

use async_trait::async_trait;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use std::sync::Arc;
use std::time::SystemTime;

const USED_PREFIX: &str = "/join_tokens/used/";

/// What a join token is allowed to bootstrap. A `trusted_cluster` token may only be used to
/// establish a leaf↔root trust relationship; every node/bot/relay join requires a `Node` token, so
/// the two flows cannot consume each other's tokens (Requirement 1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    #[default]
    Node,
    TrustedCluster,
}

/// A configured join token. The secret is stored only as a bcrypt hash.
#[derive(Debug, Clone)]
pub struct AllowedToken {
    pub value_hash: String,
    pub roles: Vec<String>,
    pub impersonate_roles: Vec<String>,
    pub single_use: bool,
    pub expires_at: Option<SystemTime>,
    pub allowed_node_names: Vec<String>,
    pub allowed_bot_names: Vec<String>,
    pub kind: TokenKind,
}

impl AllowedToken {
    /// Build from a plaintext secret, hashing it at the given bcrypt cost (production: 12).
    pub fn from_plaintext(plaintext: &str, roles: Vec<String>, cost: u32) -> Result<Self> {
        let value_hash = bcrypt::hash(plaintext, cost)
            .map_err(|e| Error::internal(format!("bcrypt hash: {e}")))?;
        Ok(AllowedToken {
            value_hash,
            roles,
            impersonate_roles: Vec::new(),
            single_use: false,
            expires_at: None,
            allowed_node_names: Vec::new(),
            allowed_bot_names: Vec::new(),
            kind: TokenKind::Node,
        })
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

/// Context for one join attempt.
#[derive(Debug, Clone, Default)]
pub struct JoinCtx {
    pub token: String,
    pub node_name: Option<String>,
    pub bot_name: Option<String>,
}

/// The result of a successful validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub roles: Vec<String>,
    pub impersonate_roles: Vec<String>,
    pub bot_name: Option<String>,
    /// The kind of the token that matched, so the caller can enforce that a join path only accepts
    /// its own token kind (Requirement 1.2).
    pub kind: TokenKind,
}

/// The join-token validation contract.
#[async_trait]
pub trait Validator: Send + Sync {
    async fn validate(&self, ctx: JoinCtx) -> Result<Granted>;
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
}

fn used_key(token_plaintext: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, token_plaintext.as_bytes());
    format!("{USED_PREFIX}{}", hex::encode(digest.as_ref()))
}

#[async_trait]
impl Validator for TokenValidator {
    async fn validate(&self, ctx: JoinCtx) -> Result<Granted> {
        // Run bcrypt against every token with no early break; record the last match.
        let mut matched: Option<&AllowedToken> = None;
        for t in &self.tokens {
            let verified = bcrypt::verify(&ctx.token, &t.value_hash).map_err(|error| {
                Error::internal(format!("join token hash verification: {error}"))
            })?;
            if verified {
                matched = Some(t);
            }
        }
        let token = match matched {
            Some(t) => t,
            None => {
                // No static token matched. If dynamic tokens are enabled, try the backend-backed
                // store (admin-minted per-relay tokens). It enforces expiry, name allowlists, and
                // single-use consumption itself.
                if self.dynamic {
                    let rec = node_tokens::NodeTokenStore::new(self.backend.clone())
                        .consume(
                            &ctx.token,
                            ctx.node_name.as_deref(),
                            ctx.bot_name.as_deref(),
                            SystemTime::now(),
                        )
                        .await?;
                    return Ok(Granted {
                        roles: rec.roles,
                        impersonate_roles: rec.impersonate_roles,
                        bot_name: ctx.bot_name,
                        kind: rec.kind,
                    });
                }
                return Err(Error::access_denied("invalid join token"));
            }
        };

        if let Some(exp) = token.expires_at {
            if SystemTime::now() >= exp {
                return Err(Error::access_denied("token_expired"));
            }
        }

        if !token.allowed_node_names.is_empty() {
            let node = ctx.node_name.as_deref().unwrap_or("");
            if !token.allowed_node_names.iter().any(|n| n == node) {
                return Err(Error::access_denied("node_name_not_allowed"));
            }
        }
        if !token.allowed_bot_names.is_empty() {
            let bot = ctx.bot_name.as_deref().unwrap_or("");
            if !token.allowed_bot_names.iter().any(|n| n == bot) {
                return Err(Error::access_denied("bot_name_not_allowed"));
            }
        }

        if token.single_use {
            let item = Item::new(used_key(&ctx.token), b"{}".to_vec());
            self.backend.create(item).await.map_err(|e| match e {
                Error::AlreadyExists(_) => Error::access_denied("token_already_used"),
                other => other,
            })?;
        }

        Ok(Granted {
            roles: token.roles.clone(),
            impersonate_roles: token.impersonate_roles.clone(),
            bot_name: ctx.bot_name,
            kind: token.kind,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;
    use std::time::Duration;

    const COST: u32 = 4; // fast for tests; production uses 12

    fn tok(secret: &str) -> TestResult<AllowedToken> {
        Ok(AllowedToken::from_plaintext(
            secret,
            vec!["node".into()],
            COST,
        )?)
    }

    #[tokio::test]
    async fn valid_token_grants_roles() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(vec![tok("s3cret")?], backend);
        let g = v
            .validate(JoinCtx {
                token: "s3cret".into(),
                ..Default::default()
            })
            .await?;
        assert_eq!(g.roles, vec!["node"]);
        Ok(())
    }

    #[tokio::test]
    async fn wrong_token_is_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(vec![tok("right")?], backend);
        let result = v
            .validate(JoinCtx {
                token: "wrong".into(),
                ..Default::default()
            })
            .await;
        assert!(matches!(result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[tokio::test]
    async fn expired_token_is_denied() -> TestResult {
        let backend = MemoryBackend::new();
        let token = tok("s")?.expires_at(SystemTime::now() - Duration::from_secs(1));
        let v = TokenValidator::new(vec![token], backend);
        let result = v
            .validate(JoinCtx {
                token: "s".into(),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: token_expired")
        );
        Ok(())
    }

    #[tokio::test]
    async fn node_name_allowlist_enforced() -> TestResult {
        let backend = MemoryBackend::new();
        let token = tok("s")?.allowed_node_names(vec!["node-1".into()]);
        let v = TokenValidator::new(vec![token], backend);
        assert!(v
            .validate(JoinCtx {
                token: "s".into(),
                node_name: Some("node-1".into()),
                ..Default::default()
            })
            .await
            .is_ok());
        let result = v
            .validate(JoinCtx {
                token: "s".into(),
                node_name: Some("node-2".into()),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: node_name_not_allowed")
        );
        Ok(())
    }

    #[tokio::test]
    async fn single_use_token_rejected_on_reuse() -> TestResult {
        let backend = MemoryBackend::new();
        let token = tok("once")?.single_use(true);
        let v = TokenValidator::new(vec![token], backend);
        assert!(v
            .validate(JoinCtx {
                token: "once".into(),
                ..Default::default()
            })
            .await
            .is_ok());
        let result = v
            .validate(JoinCtx {
                token: "once".into(),
                ..Default::default()
            })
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
        let v1 = TokenValidator::new(vec![tok("once")?.single_use(true)], backend.clone());
        v1.validate(JoinCtx {
            token: "once".into(),
            ..Default::default()
        })
        .await?;

        let v2 = TokenValidator::new(vec![tok("once")?.single_use(true)], backend);
        let result = v2
            .validate(JoinCtx {
                token: "once".into(),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: token_already_used")
        );
        Ok(())
    }

    #[tokio::test]
    async fn token_kind_defaults_to_node_and_propagates() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(vec![tok("n")?], backend);
        let g = v
            .validate(JoinCtx {
                token: "n".into(),
                ..Default::default()
            })
            .await?;
        assert_eq!(g.kind, TokenKind::Node, "default token kind is Node");
        Ok(())
    }

    #[tokio::test]
    async fn trusted_cluster_token_kind_propagates() -> TestResult {
        let backend = MemoryBackend::new();
        let token = AllowedToken::from_plaintext("tc", vec![], COST)?
            .with_kind(TokenKind::TrustedCluster)
            .single_use(true);
        let v = TokenValidator::new(vec![token], backend);
        let g = v
            .validate(JoinCtx {
                token: "tc".into(),
                ..Default::default()
            })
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
        let token = AllowedToken::from_plaintext("b", vec!["bot".into()], COST)?
            .with_impersonate(vec!["viewer".into()]);
        let v = TokenValidator::new(vec![token], backend);
        let g = v
            .validate(JoinCtx {
                token: "b".into(),
                bot_name: Some("bot-1".into()),
                ..Default::default()
            })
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
        }
    }

    #[tokio::test]
    async fn dynamic_token_validates_and_grants_roles() -> TestResult {
        let backend = MemoryBackend::new();
        // No static tokens; the token lives only in the dynamic store.
        NodeTokenStore::new(backend.clone())
            .mint("dyn-secret", node_rec(&["node", "app", "proxy"]))
            .await?;
        let v = TokenValidator::new(Vec::new(), backend).with_dynamic(true);
        let g = v
            .validate(JoinCtx {
                token: "dyn-secret".into(),
                node_name: Some("relay-1".into()),
                ..Default::default()
            })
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
        NodeTokenStore::new(backend.clone())
            .mint("bound", r)
            .await?;
        let v = TokenValidator::new(Vec::new(), backend).with_dynamic(true);
        let result = v
            .validate(JoinCtx {
                token: "bound".into(),
                node_name: Some("relay-2".into()),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: node_name_not_allowed")
        );
        Ok(())
    }

    #[tokio::test]
    async fn dynamic_disabled_does_not_consult_store() -> TestResult {
        let backend = MemoryBackend::new();
        NodeTokenStore::new(backend.clone())
            .mint("dyn-secret", node_rec(&["node"]))
            .await?;
        // dynamic defaults to false → the dynamic token must NOT validate.
        let v = TokenValidator::new(Vec::new(), backend);
        let result = v
            .validate(JoinCtx {
                token: "dyn-secret".into(),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: invalid join token")
        );
        Ok(())
    }

    #[tokio::test]
    async fn static_token_still_wins_when_dynamic_enabled() -> TestResult {
        let backend = MemoryBackend::new();
        let v = TokenValidator::new(vec![tok("static-secret")?], backend).with_dynamic(true);
        let g = v
            .validate(JoinCtx {
                token: "static-secret".into(),
                ..Default::default()
            })
            .await?;
        assert_eq!(g.roles, vec!["node"]);
        Ok(())
    }
}
