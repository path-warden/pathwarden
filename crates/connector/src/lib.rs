//! Connector credential lifecycle (design.md §3.11; Requirement 7).
//!
//! The connector (machine-identity agent) persists its short-lived credentials to a destination
//! directory and decides when to re-join vs renew. This crate implements that persistence and the
//! renewal decision; the network lifecycle (join → fetch bot roles → impersonate → app certs →
//! reverse tunnel, with the renewal loop) composes these with `pw-authclient` against the auth
//! endpoints.
//!
//! Files written atomically with mode 0600: `tls-cert.pem`, `tls-key.pem`, `trust-enrollment.json`,
//! and `token-hash` (so a changed join token forces a re-join).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod applications;
pub mod forward;
pub mod identity;
pub mod supervisor;
pub mod workload_enrollment;
pub mod workload_socket;

use pw_errs::{Error, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const CERT_FILE: &str = "tls-cert.pem";
const KEY_FILE: &str = "tls-key.pem";
const TRUST_FILE: &str = "trust-enrollment.json";
const HASH_FILE: &str = "token-hash";

/// A connector's on-disk credential set.
///
/// The trust enrollment is a signed, finite snapshot plus an independently
/// authenticated recovery identity.  It intentionally has no `Debug` impl.
#[derive(Clone)]
pub struct Credentials {
    pub cert_pem: String,
    pub key_pem: String,
    pub trust: pw_authclient::TrustEnrollment,
    pub token_hash: String,
}

impl Credentials {
    pub fn not_after(&self) -> Result<SystemTime> {
        let der = pw_ca::pem_to_der(&self.cert_pem)?;
        let parsed = pw_identity::parse_cert_der(&der)?;
        Ok(parsed.not_after)
    }

    pub fn is_expired(&self, now: SystemTime) -> Result<bool> {
        Ok(now >= self.not_after()?)
    }

    pub fn needs_renewal(&self, now: SystemTime, interval: Duration) -> Result<bool> {
        Ok(now + interval >= self.not_after()?)
    }

    pub fn trust_view(&self, cluster: &str, now: SystemTime) -> Result<pw_ca::TrustView> {
        self.trust.live_view(cluster, now)
    }
}

/// Reads and writes [`Credentials`] under a destination directory.
#[derive(Clone)]
pub struct CredentialStore {
    dir: PathBuf,
}

impl CredentialStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        CredentialStore { dir: dir.into() }
    }

    /// Persist each credential file with fsync, atomic replacement, and mode 0600.
    pub fn save(&self, creds: &Credentials) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| Error::internal(format!("create dir: {e}")))?;
        write_atomic(&self.dir.join(CERT_FILE), creds.cert_pem.as_bytes())?;
        write_atomic(&self.dir.join(KEY_FILE), creds.key_pem.as_bytes())?;
        let trust = serde_json::to_vec(&creds.trust)
            .map_err(|error| Error::internal(format!("encode trust enrollment: {error}")))?;
        write_atomic(&self.dir.join(TRUST_FILE), &trust)?;
        write_atomic(&self.dir.join(HASH_FILE), creds.token_hash.as_bytes())?;
        Ok(())
    }

    /// Load credentials, returning `Ok(None)` if none are stored yet.
    pub fn load(&self) -> Result<Option<Credentials>> {
        let cert_path = self.dir.join(CERT_FILE);
        if !cert_path.exists() {
            return Ok(None);
        }
        let cert_pem = read(&cert_path)?;
        let key_pem = read(&self.dir.join(KEY_FILE))?;
        let trust_bytes = std::fs::read(self.dir.join(TRUST_FILE))
            .map_err(|e| Error::not_found(format!("read trust enrollment: {e}")))?;
        let trust = serde_json::from_slice(&trust_bytes)
            .map_err(|error| Error::bad_parameter(format!("decode trust enrollment: {error}")))?;
        let token_hash = read(&self.dir.join(HASH_FILE))?;
        if token_hash.is_empty() {
            return Err(Error::bad_parameter(
                "empty persisted connector token binding",
            ));
        }
        Ok(Some(Credentials {
            cert_pem,
            key_pem,
            trust,
            token_hash,
        }))
    }

    /// Join only without stored credentials or after an explicit token change.
    /// An expired or malformed same-token identity fails closed without rejoining.
    pub fn startup_action(
        &self,
        current_token_hash: &str,
        now: SystemTime,
    ) -> Result<StartupAction> {
        match self.load()? {
            None => Ok(StartupAction::Join),
            Some(creds) => {
                if creds.token_hash != current_token_hash {
                    return Ok(StartupAction::Join);
                }
                if creds.is_expired(now)? {
                    return Err(Error::access_denied("stored connector credentials expired"));
                }
                Ok(StartupAction::Renew(Box::new(creds)))
            }
        }
    }
}

/// What the connector should do on startup.
#[derive(Clone)]
pub enum StartupAction {
    /// No stored credentials or an explicit token change — join with the token.
    Join,
    /// Valid credentials exist — renew immediately and continue.
    Renew(Box<Credentials>),
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let nonce = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or_default();
    let tmp = path.with_extension(format!("tmp-{}-{nonce}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| Error::internal(format!("write tmp: {e}")))?;
    file.write_all(data)
        .map_err(|e| Error::internal(format!("write tmp: {e}")))?;
    file.sync_all()
        .map_err(|e| Error::internal(format!("sync tmp: {e}")))?;
    std::fs::rename(&tmp, path).map_err(|e| Error::internal(format!("rename: {e}")))?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| Error::internal(format!("sync parent: {e}")))?;
    }
    Ok(())
}
pub(crate) fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::internal(format!("create parent: {e}")))?;
    }
    write_atomic(path, data)
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|e| Error::not_found(format!("read {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_test_support::{required, TestResult};
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> TestResult<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())?;
        let dir = std::env::temp_dir().join(format!("pw-conn-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn cleanup(dir: &Path) -> TestResult {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[test]
    fn workload_restart_recovers_same_csr_and_rereads_rotating_projections() -> TestResult {
        use crate::workload_enrollment::WorkloadEnrollmentStore;
        let dir = temp_dir("workload-restart")?;
        let store = WorkloadEnrollmentStore::new(&dir);
        let join = dir.join("join").to_string_lossy().into_owned();
        let issue = dir.join("issue").to_string_lossy().into_owned();
        let original = store.load_or_generate("binding", &join, &issue)?;
        let loaded =
            WorkloadEnrollmentStore::new(&dir).load_or_generate("binding", &join, &issue)?;
        assert!(
            loaded.csr_pem == original.csr_pem
                && loaded.private_key_pem == original.private_key_pem
        );
        assert!(store
            .load_or_generate("another-binding", &join, &issue)
            .is_err());
        assert!(store.load_or_generate("binding", &join, &join).is_err());
        std::fs::write(&join, "enrollment")?;
        std::fs::write(&issue, "issuance")?;
        assert_eq!(
            WorkloadEnrollmentStore::read_token(&loaded, true)?,
            "issuance"
        );
        std::fs::write(&join, "rotated")?;
        assert_eq!(
            WorkloadEnrollmentStore::read_token(&loaded, false)?,
            "rotated"
        );
        cleanup(&dir)
    }

    async fn issue_cert(
        ttl: Duration,
    ) -> TestResult<(String, String, pw_authclient::TrustEnrollment)> {
        let backend = pw_backend::MemoryBackend::new();
        let ca = CertAuthority::load_or_init(
            "test",
            Encryptor::from_master(b"k")?,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
        )
        .await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: "connector-issue-cert".into(),
                actor: "system".into(),
                expires: None,
                username: "bot".into(),
                checks: Vec::new(),
                roles: vec!["bot".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl,
                renewable: true,
                bot_name: Some("bot".into()),
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                host_binding: None,
                route_to_database: None,
            })
            .await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: "connector-recovery-cert".into(),
                actor: "system".into(),
                name: "connector".into(),
                dns_names: Vec::new(),
                ttl: Duration::from_secs(3600),
                checks: Vec::new(),
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::new(
            ca.trust_view(pw_ca::CaType::Tls).await?,
            ca.recovery_anchor().await?,
            recovery.cert_pem,
            recovery.key_pem,
        )?;
        Ok((pair.cert_pem, pair.key_pem, trust))
    }

    #[tokio::test]
    async fn save_and_load_roundtrip() -> TestResult {
        let dir = temp_dir("roundtrip")?;
        let (cert, key, trust) = issue_cert(Duration::from_secs(3600)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            trust,
            token_hash: "abc123".into(),
        };
        let store = CredentialStore::new(&dir);
        store.save(&creds)?;
        let loaded = required(store.load()?, "saved connector credentials")?;
        assert_eq!(loaded.cert_pem, creds.cert_pem);
        assert_eq!(loaded.key_pem, creds.key_pem);
        assert_eq!(loaded.token_hash, creds.token_hash);
        assert_eq!(loaded.trust.view_version(), creds.trust.view_version());
        cleanup(&dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn saved_files_are_mode_0600() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms")?;
        let (cert, key, trust) = issue_cert(Duration::from_secs(3600)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            trust,
            token_hash: "h".into(),
        };
        CredentialStore::new(&dir).save(&creds)?;
        let mode = std::fs::metadata(dir.join("tls-key.pem"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        cleanup(&dir)?;
        Ok(())
    }

    #[test]
    fn load_missing_returns_none() -> TestResult {
        let dir = temp_dir("missing")?;
        assert!(CredentialStore::new(&dir).load()?.is_none());
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn needs_renewal_within_interval() -> TestResult {
        let (cert, key, trust) = issue_cert(Duration::from_secs(600)).await?; // 10 min
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            trust,
            token_hash: "h".into(),
        };
        let now = SystemTime::now();
        // 30-min interval > 10-min remaining -> needs renewal.
        assert!(creds.needs_renewal(now, Duration::from_secs(1800))?);
        // 1-min interval < 10-min remaining -> not yet.
        assert!(!creds.needs_renewal(now, Duration::from_secs(60))?);
        assert!(!creds.is_expired(now)?);
        Ok(())
    }

    #[tokio::test]
    async fn startup_action_rejoin_on_token_change() -> TestResult {
        let dir = temp_dir("rejoin")?;
        let (cert, key, trust) = issue_cert(Duration::from_secs(3600)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            trust,
            token_hash: "old-hash".into(),
        };
        let store = CredentialStore::new(&dir);
        store.save(&creds)?;
        let now = SystemTime::now();
        // Same token hash -> renew with the existing creds.
        assert!(matches!(
            store.startup_action("old-hash", now)?,
            StartupAction::Renew(_)
        ));
        // Changed token hash -> re-join.
        assert!(matches!(
            store.startup_action("new-hash", now)?,
            StartupAction::Join
        ));
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn persisted_identity_failure_never_implicitly_rejoins() -> TestResult {
        let dir = temp_dir("expired")?;
        let (cert, key, trust) = issue_cert(Duration::from_secs(1)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            trust,
            token_hash: "h".into(),
        };
        let store = CredentialStore::new(&dir);
        store.save(&creds)?;
        // Evaluate at a time well past expiry.
        let future = SystemTime::now() + Duration::from_secs(120);
        assert!(matches!(
            store.startup_action("h", future),
            Err(Error::AccessDenied(_))
        ));
        let mut corrupt = creds;
        corrupt.cert_pem = "invalid certificate".into();
        store.save(&corrupt)?;
        assert!(store.startup_action("h", future).is_err());
        assert!(matches!(
            store.startup_action("rotated-token", future)?,
            StartupAction::Join
        ));
        std::fs::remove_file(dir.join(HASH_FILE))?;
        assert!(store.startup_action("rotated-token", future).is_err());
        cleanup(&dir)?;
        Ok(())
    }
}
