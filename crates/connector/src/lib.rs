//! Connector credential lifecycle (design.md §3.11; Requirement 7).
//!
//! The connector (machine-identity agent) persists its short-lived credentials to a destination
//! directory and decides when to re-join vs renew. This crate implements that persistence and the
//! renewal decision; the network lifecycle (join → fetch bot roles → impersonate → app certs →
//! reverse tunnel, with the renewal loop) composes these with `pw-authclient` against the auth
//! endpoints.
//!
//! Files written (atomically, mode 0600): `tls-cert.pem`, `tls-key.pem`, `tls-ca-cert.pem`, and
//! `token-hash` (so a changed join token forces a re-join).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod forward;

use pw_errs::{Error, Result};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const CERT_FILE: &str = "tls-cert.pem";
const KEY_FILE: &str = "tls-key.pem";
const CA_FILE: &str = "tls-ca-cert.pem";
const HASH_FILE: &str = "token-hash";

/// A connector's on-disk credential set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub token_hash: String,
}

impl Credentials {
    /// The certificate's `notAfter`, parsed from the PEM.
    pub fn not_after(&self) -> Result<SystemTime> {
        let der = pw_ca::pem_to_der(&self.cert_pem)?;
        let parsed = pw_identity::parse_cert_der(&der)?;
        Ok(parsed.not_after)
    }

    /// Whether the certificate is already expired relative to `now`.
    pub fn is_expired(&self, now: SystemTime) -> Result<bool> {
        Ok(now >= self.not_after()?)
    }

    /// Whether the certificate should be renewed: it is within `interval` of expiry (or expired).
    pub fn needs_renewal(&self, now: SystemTime, interval: Duration) -> Result<bool> {
        Ok(now + interval >= self.not_after()?)
    }
}

/// Reads and writes [`Credentials`] under a destination directory.
pub struct CredentialStore {
    dir: PathBuf,
}

impl CredentialStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        CredentialStore { dir: dir.into() }
    }

    /// Persist credentials atomically (temp file → fsync-less rename), each file mode 0600.
    pub fn save(&self, creds: &Credentials) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| Error::internal(format!("create dir: {e}")))?;
        write_atomic(&self.dir.join(CERT_FILE), creds.cert_pem.as_bytes())?;
        write_atomic(&self.dir.join(KEY_FILE), creds.key_pem.as_bytes())?;
        write_atomic(&self.dir.join(CA_FILE), creds.ca_cert_pem.as_bytes())?;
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
        let ca_cert_pem = read(&self.dir.join(CA_FILE))?;
        let hash_path = self.dir.join(HASH_FILE);
        let token_hash = match std::fs::read_to_string(&hash_path) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => {
                return Err(Error::not_found(format!(
                    "read {}: {error}",
                    hash_path.display()
                )))
            }
        };
        Ok(Some(Credentials {
            cert_pem,
            key_pem,
            ca_cert_pem,
            token_hash,
        }))
    }

    /// Decide the startup action given stored creds, the current join token hash, and the renewal
    /// interval (Requirement 7.3): re-join if no creds, a changed token, an unparseable/expired
    /// cert; otherwise renew.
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
                match creds.is_expired(now) {
                    Ok(true) | Err(_) => Ok(StartupAction::Join),
                    Ok(false) => Ok(StartupAction::Renew(creds)),
                }
            }
        }
    }
}

/// What the connector should do on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupAction {
    /// No valid credentials — join the cluster with the token.
    Join,
    /// Valid credentials exist — renew immediately and continue.
    Renew(Credentials),
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| Error::internal(format!("write tmp: {e}")))?;
    set_mode_0600(&tmp)?;
    std::fs::rename(&tmp, path).map_err(|e| Error::internal(format!("rename: {e}")))?;
    Ok(())
}

/// Atomically write an app's issued cert+key into `dir` (created if missing), both mode 0600 — the
/// single atomic writer, so a partially-written credential is never observed (Requirement 11.4).
pub fn write_app_creds(dir: &str, cert: &str, key: &str) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| Error::internal(format!("create {dir}: {e}")))?;
    write_atomic(&Path::new(dir).join("tls-cert.pem"), cert.as_bytes())?;
    write_atomic(&Path::new(dir).join("tls-key.pem"), key.as_bytes())?;
    Ok(())
}

#[cfg(unix)]
fn set_mode_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::internal(format!("chmod: {e}")))
}

#[cfg(not(unix))]
fn set_mode_0600(_path: &Path) -> Result<()> {
    Ok(())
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

    async fn issue_cert(ttl: Duration) -> TestResult<(String, String)> {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let pair = ca
            .issue_tls(TlsCertReq {
                username: "bot".into(),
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
                route_to_database: None,
            })
            .await?;
        Ok((pair.cert_pem, pair.key_pem))
    }

    #[tokio::test]
    async fn save_and_load_roundtrip() -> TestResult {
        let dir = temp_dir("roundtrip")?;
        let (cert, key) = issue_cert(Duration::from_secs(3600)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            ca_cert_pem: "ca".into(),
            token_hash: "abc123".into(),
        };
        let store = CredentialStore::new(&dir);
        store.save(&creds)?;
        let loaded = required(store.load()?, "saved connector credentials")?;
        assert_eq!(loaded, creds);
        cleanup(&dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn saved_files_are_mode_0600() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms")?;
        let (cert, key) = issue_cert(Duration::from_secs(3600)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            ca_cert_pem: "ca".into(),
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
        let (cert, key) = issue_cert(Duration::from_secs(600)).await?; // 10 min
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            ca_cert_pem: "ca".into(),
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
        let (cert, key) = issue_cert(Duration::from_secs(3600)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            ca_cert_pem: "ca".into(),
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
        assert_eq!(store.startup_action("new-hash", now)?, StartupAction::Join);
        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn startup_action_rejoin_on_expired_cert() -> TestResult {
        let dir = temp_dir("expired")?;
        // 1-second cert; wait until it's expired.
        let (cert, key) = issue_cert(Duration::from_secs(1)).await?;
        let creds = Credentials {
            cert_pem: cert,
            key_pem: key,
            ca_cert_pem: "ca".into(),
            token_hash: "h".into(),
        };
        let store = CredentialStore::new(&dir);
        store.save(&creds)?;
        // Evaluate at a time well past expiry.
        let future = SystemTime::now() + Duration::from_secs(120);
        assert_eq!(store.startup_action("h", future)?, StartupAction::Join);
        cleanup(&dir)?;
        Ok(())
    }
}
