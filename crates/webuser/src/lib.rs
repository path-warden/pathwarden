//! Local web-user store for admin-console login (specs/admin-console-completion; Requirements 1-3).
//!
//! pathwarden is otherwise cert/OIDC/token based and has no password backend. The admin console
//! needs a self-contained login so a fresh cluster is reachable from a browser with no CLI cert and
//! no external IdP. This crate provides that: web users (`username` + bcrypt password hash + roles)
//! persisted in the key-value backend under `/web_users/`, with verify/CRUD and a bootstrap that
//! seeds an initial `admin`. Passwords are hashed with `bcrypt` (the same primitive join tokens use);
//! the plaintext and the hash never leave the process.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const PREFIX: &str = "/web_users/";

/// A persisted local web user. The `password_hash` is bcrypt and is never serialized into any API
/// response (callers use [`WebUserView`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebUser {
    pub username: String,
    pub roles: Vec<String>,
    pub password_hash: String,
}

/// A secret-free projection of a web user, safe to return from the admin API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebUserView {
    pub username: String,
    pub roles: Vec<String>,
}

fn key(username: &str) -> String {
    format!("{PREFIX}{username}")
}

/// The half-open `[start, end)` range covering every web-user key.
fn range() -> (String, String) {
    let mut end = PREFIX.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    (
        PREFIX.to_string(),
        String::from_utf8(end).unwrap_or_else(|_| format!("{PREFIX}\u{7f}")),
    )
}

/// Validate a username is safe as a backend key and well-formed: non-empty and only
/// `[A-Za-z0-9_.-]`, so it can never escape [`PREFIX`].
fn validate_username(username: &str) -> Result<()> {
    if username.is_empty() {
        return Err(Error::bad_parameter("web user: username must not be empty"));
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(Error::bad_parameter(format!(
            "web user: username '{username}' has invalid characters (allowed: A-Z a-z 0-9 . - _)"
        )));
    }
    Ok(())
}

fn validate_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(Error::bad_parameter("web user: password must not be empty"));
    }
    // bcrypt silently truncates beyond 72 bytes; reject so a long passphrase isn't quietly shortened.
    if password.len() > 72 {
        return Err(Error::bad_parameter(
            "web user: password must be at most 72 bytes",
        ));
    }
    Ok(())
}

/// Local web-user store backed by the key-value [`Backend`].
pub struct WebUserStore {
    backend: Arc<dyn Backend>,
    cost: u32,
}

impl WebUserStore {
    pub fn new(backend: Arc<dyn Backend>, cost: u32) -> Self {
        WebUserStore { backend, cost }
    }

    async fn load(&self, username: &str) -> Result<Option<WebUser>> {
        match self.backend.get(&key(username)).await {
            Ok(item) => {
                let u: WebUser = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("web user decode: {e}")))?;
                Ok(Some(u))
            }
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn store(&self, user: &WebUser) -> Result<()> {
        let value = serde_json::to_vec(user)
            .map_err(|e| Error::internal(format!("web user encode: {e}")))?;
        self.backend
            .put(Item::new(key(&user.username), value))
            .await?;
        Ok(())
    }

    fn hash(&self, password: &str) -> Result<String> {
        bcrypt::hash(password, self.cost).map_err(|e| Error::internal(format!("bcrypt hash: {e}")))
    }

    /// Verify a login. Returns the user's roles on success, `None` on any mismatch (unknown user or
    /// wrong password). On the unknown-user path a hash is still computed so the response time does
    /// not reveal whether the username exists.
    pub async fn verify(&self, username: &str, password: &str) -> Result<Option<Vec<String>>> {
        match self.load(username).await? {
            Some(user) => {
                if bcrypt::verify(password, &user.password_hash).unwrap_or(false) {
                    Ok(Some(user.roles))
                } else {
                    Ok(None)
                }
            }
            None => {
                // Constant-work miss path: do equivalent bcrypt work, then deny.
                self.hash(password)?;
                Ok(None)
            }
        }
    }

    /// Create or replace a web user with a freshly hashed password.
    pub async fn put(&self, username: &str, roles: Vec<String>, password: &str) -> Result<()> {
        validate_username(username)?;
        validate_password(password)?;
        let user = WebUser {
            username: username.to_string(),
            roles,
            password_hash: self.hash(password)?,
        };
        self.store(&user).await
    }

    /// Reset an existing user's password. Fails with `NotFound` if the user is absent.
    pub async fn set_password(&self, username: &str, password: &str) -> Result<()> {
        validate_password(password)?;
        let mut user = self
            .load(username)
            .await?
            .ok_or_else(|| Error::not_found(format!("web user '{username}'")))?;
        user.password_hash = self.hash(password)?;
        self.store(&user).await
    }

    /// Update an existing user's roles. Fails with `NotFound` if the user is absent.
    pub async fn set_roles(&self, username: &str, roles: Vec<String>) -> Result<()> {
        let mut user = self
            .load(username)
            .await?
            .ok_or_else(|| Error::not_found(format!("web user '{username}'")))?;
        user.roles = roles;
        self.store(&user).await
    }

    /// Whether a web user exists.
    pub async fn exists(&self, username: &str) -> Result<bool> {
        Ok(self.load(username).await?.is_some())
    }

    /// Delete a web user. Fails with `NotFound` if absent.
    pub async fn delete(&self, username: &str) -> Result<()> {
        self.backend.delete(&key(username)).await
    }

    /// List all web users as secret-free views (sorted by username; the backend yields sorted keys).
    pub async fn list(&self) -> Result<Vec<WebUserView>> {
        let (start, end) = range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let u: WebUser = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("web user decode: {e}")))?;
            out.push(WebUserView {
                username: u.username,
                roles: u.roles,
            });
        }
        Ok(out)
    }

    /// Ensure an admin web user exists at startup (Requirement 2):
    /// - `Some((user, pass))` → upsert that user with the `admin` role; returns `Ok(None)`.
    /// - `None` and the store is empty → create `admin` with a generated password; returns
    ///   `Ok(Some(password))` for the caller to log once.
    /// - `None` and the store is non-empty → no-op; returns `Ok(None)`.
    pub async fn ensure_admin_bootstrap(
        &self,
        env_admin: Option<(String, String)>,
    ) -> Result<Option<String>> {
        if let Some((username, password)) = env_admin {
            let roles = vec!["admin".to_string()];
            self.put(&username, roles, &password).await?;
            return Ok(None);
        }
        if self.list().await?.is_empty() {
            let password = generate_password()?;
            self.put("admin", vec!["admin".to_string()], &password)
                .await?;
            return Ok(Some(password));
        }
        Ok(None)
    }
}

/// Generate a random, log-displayable bootstrap password (18 random bytes, hex-encoded → 36 chars).
fn generate_password() -> Result<String> {
    let mut bytes = [0u8; 18];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::internal("web user: rng failure generating bootstrap password"))?;
    Ok(hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::{required, TestResult};

    // Low bcrypt cost keeps tests fast; production uses 12.
    const TEST_COST: u32 = 4;

    fn store() -> WebUserStore {
        WebUserStore::new(MemoryBackend::new(), TEST_COST)
    }

    #[tokio::test]
    async fn put_hashes_and_verify_accepts_correct_password() -> TestResult {
        let s = store();
        s.put("alice", vec!["admin".into()], "s3cret").await?;

        // The stored value is a bcrypt hash, never the plaintext.
        let raw = s.backend.get(&key("alice")).await?;
        let stored: WebUser = serde_json::from_slice(&raw.value)?;
        assert!(stored.password_hash.starts_with("$2"));
        assert_ne!(stored.password_hash, "s3cret");
        assert!(!stored.password_hash.contains("s3cret"));

        // Correct password yields the roles; wrong password and unknown user yield None.
        assert_eq!(
            s.verify("alice", "s3cret").await?,
            Some(vec!["admin".to_string()])
        );
        assert_eq!(s.verify("alice", "wrong").await?, None);
        assert_eq!(s.verify("ghost", "s3cret").await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn list_never_exposes_hashes() -> TestResult {
        let s = store();
        s.put("alice", vec!["admin".into()], "p1").await?;
        s.put("bob", vec!["viewer".into()], "p2").await?;
        let users = s.list().await?;
        assert_eq!(users.len(), 2);
        // WebUserView has no password field; serializing it must not contain a hash.
        let json = serde_json::to_string(&users)?;
        assert!(!json.contains("$2"));
        assert!(!json.contains("password"));
        assert_eq!(users[0].username, "alice");
        assert_eq!(users[0].roles, vec!["admin".to_string()]);
        Ok(())
    }

    #[tokio::test]
    async fn set_password_and_set_roles_roundtrip() -> TestResult {
        let s = store();
        s.put("alice", vec!["viewer".into()], "old").await?;

        s.set_password("alice", "new").await?;
        assert_eq!(s.verify("alice", "old").await?, None);
        assert_eq!(
            s.verify("alice", "new").await?,
            Some(vec!["viewer".to_string()])
        );

        s.set_roles("alice", vec!["admin".into(), "viewer".into()])
            .await?;
        assert_eq!(
            s.verify("alice", "new").await?,
            Some(vec!["admin".to_string(), "viewer".to_string()])
        );

        // Mutations on a missing user are NotFound.
        assert!(matches!(
            s.set_password("ghost", "x").await,
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            s.set_roles("ghost", vec![]).await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn delete_removes_login() -> TestResult {
        let s = store();
        s.put("alice", vec!["admin".into()], "p").await?;
        assert!(s.exists("alice").await?);
        s.delete("alice").await?;
        assert!(!s.exists("alice").await?);
        assert_eq!(s.verify("alice", "p").await?, None);
        assert!(matches!(s.delete("ghost").await, Err(Error::NotFound(_))));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_username_or_password_rejected_with_no_write() -> TestResult {
        let s = store();
        assert!(matches!(
            s.put("", vec![], "p").await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            s.put("../etc", vec![], "p").await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            s.put("alice", vec![], "").await,
            Err(Error::BadParameter(_))
        ));
        // bcrypt truncates beyond 72 bytes; an over-long password is rejected, not silently shortened.
        let too_long = "x".repeat(73);
        assert!(matches!(
            s.put("alice", vec![], &too_long).await,
            Err(Error::BadParameter(_))
        ));
        assert!(s.put("alice", vec![], &"x".repeat(72)).await.is_ok());
        assert!(s.list().await?.len() == 1);
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_env_admin_upserts() -> TestResult {
        let s = store();
        let generated = s
            .ensure_admin_bootstrap(Some(("root".into(), "envpass".into())))
            .await?;
        assert!(
            generated.is_none(),
            "env path returns no generated password"
        );
        assert_eq!(
            s.verify("root", "envpass").await?,
            Some(vec!["admin".to_string()])
        );
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_generates_admin_when_empty() -> TestResult {
        let s = store();
        let generated = s.ensure_admin_bootstrap(None).await?;
        let pw = required(generated, "empty store did not generate a password")?;
        assert_eq!(pw.len(), 36);
        assert_eq!(
            s.verify("admin", &pw).await?,
            Some(vec!["admin".to_string()])
        );
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_noop_when_users_exist_and_no_env() -> TestResult {
        let s = store();
        s.put("alice", vec!["viewer".into()], "p").await?;
        let generated = s.ensure_admin_bootstrap(None).await?;
        assert!(generated.is_none(), "non-empty store + no env → no-op");
        // The existing user is untouched and no admin was created.
        assert!(!s.exists("admin").await?);
        assert_eq!(
            s.verify("alice", "p").await?,
            Some(vec!["viewer".to_string()])
        );
        Ok(())
    }
}
