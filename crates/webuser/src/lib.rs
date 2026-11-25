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

mod federated;
pub use federated::{federated_principal, FederatedAlias, FederatedRebind};

use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_locks::revocation::account_key;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const PREFIX: &str = "/web_users/";
const OP_PREFIX: &str = "/web_user_operations/";

fn operation_key(operation_id: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, operation_id.as_bytes());
    format!("{OP_PREFIX}{}", hex::encode(digest.as_ref()))
}
/// A persisted local web user. The `password_hash` is bcrypt and is never serialized into any API
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebUser {
    pub username: String,
    pub roles: Vec<String>,
    pub password_hash: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct UserEnvelope<U = WebUser> {
    user: U,
    release: ReleaseRef,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OperationRecord<S = String, R = Vec<String>> {
    username: S,
    actor: S,
    action: S,
    roles: Option<R>,
    password_hash: Option<S>,
    release: ReleaseRef,
}
#[derive(Clone, Copy)]
struct WebUserOperation<'a> {
    actor: &'a str,
    operation_id: &'a str,
    action: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebUserView {
    pub username: String,
    pub roles: Vec<String>,
}

/// An accepted account view paired with the exact backend revision guard used to read it.
/// The guard is intentionally not part of [`WebUserView`] and never exposes password material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountAuthority {
    pub user: WebUserView,
    pub check: Condition,
}

impl AccountAuthority {
    fn from_user(user: &WebUser, revision: String) -> Self {
        Self {
            user: WebUserView {
                username: user.username.clone(),
                roles: user.roles.clone(),
            },
            check: Condition::Revision {
                key: key(&user.username),
                revision,
            },
        }
    }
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
    audit: Arc<dyn Log>,
    cost: u32,
}

impl WebUserStore {
    pub fn new(backend: Arc<dyn Backend>, cost: u32, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::unavailable(
                "web-user audit is not bound to user backend",
            ));
        }
        Ok(WebUserStore {
            backend,
            audit,
            cost,
        })
    }

    fn hash(&self, password: &str) -> Result<String> {
        bcrypt::hash(password, self.cost)
            .map_err(|e| Error::internal(format!("web user password hash: {e}")))
    }

    async fn verify_release(&self, release: &ReleaseRef, revision: &str) -> Result<()> {
        let receipt = match self.audit.check_release(release).await {
            Ok(receipt) => receipt,
            Err(Error::NotFound(_)) => {
                return Err(Error::access_denied("web user acceptance is missing"))
            }
            Err(error) => return Err(error),
        };
        if receipt.committed_revision != revision {
            return Err(Error::access_denied(
                "web user revision does not match accepted evidence",
            ));
        }
        Ok(())
    }

    async fn load_with_revision(&self, username: &str) -> Result<Option<(WebUser, String)>> {
        let item = match self.backend.get(&key(username)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let envelope: UserEnvelope = serde_json::from_slice(&item.value).map_err(|e| {
            Error::access_denied(format!("web user row is not an accepted envelope: {e}"))
        })?;
        if envelope.user.username != username {
            return Err(Error::access_denied(
                "web user row username does not match its key",
            ));
        }
        self.verify_release(&envelope.release, &item.revision)
            .await?;
        Ok(Some((envelope.user, item.revision)))
    }
    async fn retry_record(
        &self,
        username: &str,
        roles: Option<&Vec<String>>,
        password: Option<&str>,
        operation: WebUserOperation<'_>,
        checks: &[Condition],
    ) -> Result<Option<()>> {
        let item = match self.backend.get(&operation_key(operation.operation_id)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let record: OperationRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::access_denied(format!("web-user operation record invalid: {e}")))?;
        self.verify_release(&record.release, &item.revision).await?;
        self.backend.watermark(checks).await?;
        let password_matches = match (password, record.password_hash.as_deref()) {
            (Some(password), Some(hash)) => bcrypt::verify(password, hash).unwrap_or(false),
            (None, None) => true,
            _ => false,
        };
        if record.username != username
            || record.actor != operation.actor
            || record.action != operation.action
            || record.release.operation_id != operation.operation_id
            || record.release.phase != "mutation"
            || roles.map(Vec::as_slice) != record.roles.as_deref()
            || !password_matches
        {
            return Err(Error::access_denied(
                "operation ID was reused for a different web-user request",
            ));
        }
        Ok(Some(()))
    }

    async fn load(&self, username: &str) -> Result<Option<WebUser>> {
        Ok(self
            .load_with_revision(username)
            .await?
            .map(|(user, _)| user))
    }

    async fn commit_user(
        &self,
        user: &WebUser,
        mut checks: Vec<Condition>,
        operation: WebUserOperation<'_>,
        requested_roles: Option<&[String]>,
        requested_password: Option<&str>,
    ) -> Result<()> {
        let event = AuditEvent::new(operation.action)
            .with("user", &user.username)
            .with("actor", operation.actor)
            .for_operation(operation.operation_id, "mutation");
        let release = event.release_ref();
        let envelope = UserEnvelope {
            user,
            release: release.clone(),
        };
        let password_hash = requested_password.map(|_| user.password_hash.as_str());
        let record = OperationRecord {
            username: user.username.as_str(),
            actor: operation.actor,
            action: operation.action,
            roles: requested_roles,
            password_hash,
            release,
        };
        let value = serde_json::to_vec(&envelope)
            .map_err(|e| Error::internal(format!("web user encode: {e}")))?;
        let journal = serde_json::to_vec(&record)
            .map_err(|e| Error::internal(format!("web user operation encode: {e}")))?;
        checks.push(Condition::Absent {
            key: operation_key(operation.operation_id),
        });
        self.audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: operation.operation_id.to_string(),
                    checks,
                    writes: vec![
                        Mutation::Put(Item::new(key(&user.username), value)),
                        Mutation::Put(Item::new(operation_key(operation.operation_id), journal)),
                    ],
                },
            )
            .await
            .map(|_| ())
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
                self.hash(password)?;
                Ok(None)
            }
        }
    }
    /// Return the accepted, secret-free account view and a revision guard suitable for a
    /// downstream audited mutation. The row and acceptance receipt are checked together.
    pub async fn authority(&self, username: &str) -> Result<Option<AccountAuthority>> {
        validate_username(username)?;
        Ok(self
            .load_with_revision(username)
            .await?
            .map(|(user, revision)| AccountAuthority::from_user(&user, revision)))
    }

    /// Verify a password and return the same accepted account authority as [`authority`].
    /// Password hashes remain confined to this method and are never exposed to callers.
    pub async fn verify_authority(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<AccountAuthority>> {
        validate_username(username)?;
        validate_password(password)?;
        let Some((user, revision)) = self.load_with_revision(username).await? else {
            self.hash(password)?;
            return Ok(None);
        };
        if !bcrypt::verify(password, &user.password_hash).unwrap_or(false) {
            return Ok(None);
        }
        Ok(Some(AccountAuthority::from_user(&user, revision)))
    }

    pub async fn put(
        &self,
        username: &str,
        roles: Vec<String>,
        password: &str,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        validate_username(username)?;
        validate_password(password)?;
        let operation = WebUserOperation {
            actor,
            operation_id,
            action: "webuser.created",
        };
        if self
            .retry_record(username, Some(&roles), Some(password), operation, &checks)
            .await?
            .is_some()
        {
            return Ok(());
        }
        let user = WebUser {
            username: username.to_string(),
            roles,
            password_hash: self.hash(password)?,
        };
        let mut checks = checks;
        checks.push(Condition::Absent {
            key: account_key(username),
        });
        checks.push(Condition::Absent { key: key(username) });
        checks.push(Condition::Absent { key: federated::alias_key(username) });
        self.commit_user(
            &user,
            checks,
            operation,
            Some(&user.roles),
            Some(password),
        )
        .await
    }
    pub async fn update(
        &self,
        username: &str,
        roles: Option<Vec<String>>,
        password: Option<&str>,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        validate_username(username)?;
        if let Some(password) = password {
            validate_password(password)?;
        }
        let operation = WebUserOperation {
            actor,
            operation_id,
            action: "webuser.updated",
        };
        if self
            .retry_record(username, roles.as_ref(), password, operation, &checks)
            .await?
            .is_some()
        {
            return Ok(());
        }
        let (current, source_revision) = self
            .load_with_revision(username)
            .await?
            .ok_or_else(|| Error::not_found("web user does not exist"))?;
        let roles_present = roles.is_some();
        let user = WebUser {
            username: current.username,
            roles: roles.unwrap_or(current.roles),
            password_hash: match password {
                Some(value) => self.hash(value)?,
                None => current.password_hash,
            },
        };
        let mut checks = checks;
        checks.push(Condition::Absent {
            key: account_key(username),
        });
        checks.push(Condition::Revision {
            key: key(username),
            revision: source_revision,
        });
        self.commit_user(
            &user,
            checks,
            operation,
            roles_present.then_some(user.roles.as_slice()),
            password,
        )
        .await
    }

    pub async fn exists(&self, username: &str) -> Result<bool> {
        Ok(self.load(username).await?.is_some())
    }
    pub fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.backend), backend as *const dyn Backend)
    }
    /// Prepare a conditional local-user deletion; this never commits.
    pub async fn prepare_delete(&self, username: &str, release: &ReleaseRef) -> Result<Batch> {
        if release.operation_id.is_empty() || release.phase != "commit" {
            return Err(Error::bad_parameter(
                "web-user deletion requires a commit release",
            ));
        }
        validate_username(username)?;
        let item = self
            .backend
            .get(&key(username))
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::not_found("web user does not exist"),
                other => other,
            })?;
        let envelope: UserEnvelope = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("unaccepted web user"))?;
        if envelope.user.username != username {
            return Err(Error::access_denied(
                "web user row username does not match its key",
            ));
        }
        self.verify_release(&envelope.release, &item.revision)
            .await?;
        Ok(Batch {
            operation_id: release.operation_id.clone(),
            checks: vec![Condition::Revision {
                key: key(username),
                revision: item.revision.clone(),
            }],
            writes: vec![Mutation::Delete {
                key: key(username),
                expected_revision: Some(item.revision),
            }],
        })
    }
    /// List all web users as secret-free views (sorted by username; the backend yields sorted keys).
    pub async fn list(&self) -> Result<Vec<WebUserView>> {
        let (start, end) = range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let envelope: UserEnvelope = serde_json::from_slice(&item.value).map_err(|e| {
                Error::access_denied(format!("web user row is not an accepted envelope: {e}"))
            })?;
            if item.key != key(&envelope.user.username) {
                return Err(Error::access_denied(
                    "web user row username does not match its key",
                ));
            }
            self.verify_release(&envelope.release, &item.revision)
                .await?;
            out.push(WebUserView {
                username: envelope.user.username,
                roles: envelope.user.roles,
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
            if self.verify(&username, &password).await?.as_ref() == Some(&roles) {
                return Ok(None);
            }
            let operation_id = format!("system:bootstrap:webuser:{}", generate_password()?);
            if self.exists(&username).await? {
                self.update(
                    &username,
                    Some(roles),
                    Some(&password),
                    "system:bootstrap",
                    &operation_id,
                    Vec::new(),
                )
                .await?;
            } else {
                self.put(
                    &username,
                    roles,
                    &password,
                    "system:bootstrap",
                    &operation_id,
                    Vec::new(),
                )
                .await?;
            }
            return Ok(None);
        }
        if self.list().await?.is_empty() {
            let password = generate_password()?;
            let operation_id = format!("system:bootstrap:webuser:{}", generate_password()?);
            self.put(
                "admin",
                vec!["admin".to_string()],
                &password,
                "system:bootstrap",
                &operation_id,
                Vec::new(),
            )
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
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_test_support::{required, TestResult};

    // Low bcrypt cost keeps tests fast; production uses 12.
    const TEST_COST: u32 = 4;

    pub(super) async fn store() -> TestResult<WebUserStore> {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        Ok(WebUserStore::new(backend, TEST_COST, audit)?)
    }

    #[tokio::test]
    async fn put_hashes_and_verify_accepts_correct_password() -> TestResult {
        let s = store().await?;
        s.put(
            "alice",
            vec!["admin".into()],
            "s3cret",
            "test-actor",
            "test-put",
            Vec::new(),
        )
        .await?;

        // The stored value is a bcrypt hash, never the plaintext.
        let raw = s.backend.get(&key("alice")).await?;
        let stored: UserEnvelope = serde_json::from_slice(&raw.value)?;
        let stored = stored.user;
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
        let s = store().await?;
        s.put(
            "alice",
            vec!["admin".into()],
            "p1",
            "test-actor",
            "test-list-alice",
            Vec::new(),
        )
        .await?;
        s.put(
            "bob",
            vec!["viewer".into()],
            "p2",
            "test-actor",
            "test-list-bob",
            Vec::new(),
        )
        .await?;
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
        let s = store().await?;
        s.put(
            "alice",
            vec!["viewer".into()],
            "old",
            "test-actor",
            "test-create",
            Vec::new(),
        )
        .await?;

        s.update(
            "alice",
            None,
            Some("new"),
            "test-actor",
            "test-password",
            Vec::new(),
        )
        .await?;
        assert_eq!(s.verify("alice", "old").await?, None);
        assert_eq!(
            s.verify("alice", "new").await?,
            Some(vec!["viewer".to_string()])
        );

        s.update(
            "alice",
            Some(vec!["admin".into(), "viewer".into()]),
            None,
            "test-actor",
            "test-roles",
            Vec::new(),
        )
        .await?;
        assert_eq!(
            s.verify("alice", "new").await?,
            Some(vec!["admin".to_string(), "viewer".to_string()])
        );

        // Mutations on a missing user are NotFound.
        assert!(matches!(
            s.update(
                "ghost",
                None,
                Some("x"),
                "test-actor",
                "test-missing-password",
                Vec::new()
            )
            .await,
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            s.update(
                "ghost",
                Some(vec![]),
                None,
                "test-actor",
                "test-missing-roles",
                Vec::new()
            )
            .await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn delete_removes_login() -> TestResult {
        let s = store().await?;
        s.put(
            "alice",
            vec!["admin".into()],
            "p",
            "test-actor",
            "test-create",
            Vec::new(),
        )
        .await?;
        let event = AuditEvent::new("webuser.deleted")
            .with("user", "alice")
            .with("actor", "test-actor")
            .for_operation("test-delete", "commit");
        let release = event.release_ref();
        let batch = s.prepare_delete("alice", &release).await?;
        s.audit
            .commit(AuditIntent::new(event, batch.checks.clone(), None), batch)
            .await?;
        assert!(!s.exists("alice").await?);
        assert_eq!(s.verify("alice", "p").await?, None);
        assert!(matches!(
            s.prepare_delete(
                "ghost",
                &ReleaseRef {
                    operation_id: "test-missing-delete".into(),
                    phase: "commit".into()
                }
            )
            .await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_username_or_password_rejected_with_no_write() -> TestResult {
        let s = store().await?;
        assert!(matches!(
            s.put(
                "",
                vec![],
                "p",
                "test-actor",
                "test-invalid-empty",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            s.put(
                "../etc",
                vec![],
                "p",
                "test-actor",
                "test-invalid-path",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            s.put(
                "alice",
                vec![],
                "",
                "test-actor",
                "test-invalid-password",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        // bcrypt truncates beyond 72 bytes; an over-long password is rejected, not silently shortened.
        let too_long = "x".repeat(73);
        assert!(matches!(
            s.put(
                "alice",
                vec![],
                &too_long,
                "test-actor",
                "test-invalid-long",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        assert!(s
            .put(
                "alice",
                vec![],
                &"x".repeat(72),
                "test-actor",
                "test-valid-boundary",
                Vec::new()
            )
            .await
            .is_ok());
        assert!(s.list().await?.len() == 1);
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_env_admin_upserts() -> TestResult {
        let s = store().await?;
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
        let s = store().await?;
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
        let s = store().await?;
        s.put(
            "alice",
            vec!["viewer".into()],
            "p",
            "test-actor",
            "test-bootstrap-existing",
            Vec::new(),
        )
        .await?;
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
