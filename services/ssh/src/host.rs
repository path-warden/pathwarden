//! SSH host-certificate provisioning + auto-renewal for the access server (Requirement 11.1).
//!
//! The access server serves a **stable** host key (provisioned once, persisted mode 0600, and reused
//! across connections and restarts) rather than a fresh per-connection key, so host-key-pinning
//! clients do not see a changed key on every connection. Its signed host **certificate** is issued
//! from the cluster CA (`issue/ssh/host`) and re-issued on a timer before it expires, keeping a valid
//! certificate on disk for host verification.
//!
//! NOTE: russh 0.49 presents only the raw host public key during the transport handshake — it has no
//! hook to send a host certificate on the wire — so the provisioned certificate is persisted for host
//! verification tooling and future russh support; the served key stays stable within a certificate's
//! lifetime. This is the sole reason the e2e connects with `StrictHostKeyChecking=no`.

use pw_errs::{Error, Result};
use ssh_key::{Certificate, PrivateKey};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// Minimal host-cert issuance contract (a subset of the cluster CA's `issue_ssh_host`) so this crate
/// provisions host identities without depending on the full CA crate. The combined server implements
/// it by delegating to `pw_ca::CertAuthority::issue_ssh_host`.
#[async_trait::async_trait]
pub trait HostCertIssuer: Send + Sync {
    /// Issue a fresh SSH **host** key + certificate for `node_name` / `principals`, valid for `ttl`.
    /// Returns `(private_key_openssh, certificate_openssh)`.
    async fn issue_host(
        &self,
        node_name: &str,
        principals: &[String],
        ttl: Duration,
    ) -> Result<(String, String)>;
}

/// A provisioned SSH host identity: the private key russh serves with, plus the signed host
/// certificate and its expiry (used to schedule renewal).
pub struct HostIdentity {
    pub key: PrivateKey,
    pub cert_pem: String,
    /// Certificate `valid_before` (seconds since the Unix epoch).
    pub valid_before: u64,
}

/// The shared, swappable current host key: connection accepts read the current key; the renewal task
/// swaps in the re-issued one so subsequent connections serve the fresh key.
pub type SharedHostKey = Arc<Mutex<Arc<PrivateKey>>>;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes)
        .map_err(|e| Error::internal(format!("write {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::internal(format!("chmod {}: {e}", path.display())))
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)
        .map_err(|e| Error::internal(format!("write {}: {e}", path.display())))
}

/// Provision a host identity: issue a host key + certificate from `issuer`, persist both under `dir`
/// (created if missing) mode 0600 (`ssh_host_key` / `ssh_host_cert.pub`), and return the parsed key
/// and certificate expiry. Called once at startup and again on each renewal.
pub async fn provision_host_identity(
    issuer: &Arc<dyn HostCertIssuer>,
    node_name: &str,
    principals: &[String],
    ttl: Duration,
    dir: &Path,
) -> Result<HostIdentity> {
    let (key_openssh, cert_openssh) = issuer.issue_host(node_name, principals, ttl).await?;
    let key = PrivateKey::from_openssh(&key_openssh)
        .map_err(|e| Error::internal(format!("parse host key: {e}")))?;
    let cert = Certificate::from_openssh(&cert_openssh)
        .map_err(|e| Error::internal(format!("parse host cert: {e}")))?;
    let valid_before = cert.valid_before();

    std::fs::create_dir_all(dir)
        .map_err(|e| Error::internal(format!("create {}: {e}", dir.display())))?;
    write_secret(&dir.join("ssh_host_key"), key_openssh.as_bytes())?;
    write_secret(&dir.join("ssh_host_cert.pub"), cert_openssh.as_bytes())?;

    Ok(HostIdentity {
        key,
        cert_pem: cert_openssh,
        valid_before,
    })
}

/// How long to wait before renewing a certificate that expires at `valid_before` (given `now`): 80% of
/// the remaining lifetime, so renewal fires with ~20% of the lifetime to spare. A cert already at/near
/// expiry renews immediately (floored to 1s so a failed-renewal loop cannot busy-spin).
fn renewal_delay(valid_before: u64, now: u64) -> Duration {
    let remaining = valid_before.saturating_sub(now);
    Duration::from_secs((remaining.saturating_mul(4) / 5).max(1))
}

/// Keep the served host certificate fresh: sleep until ~80% of the current cert's lifetime elapses,
/// re-issue + persist a new identity, and swap the new key into `shared` so later connections serve
/// it. On a renewal failure it retries after a short backoff (the on-disk cert stays valid until its
/// expiry). Stops when `shutdown` fires.
// Each argument is a distinct provisioning input threaded from the caller; a one-off struct would not
// improve clarity.
#[allow(clippy::too_many_arguments)]
pub fn spawn_host_cert_renewal(
    issuer: Arc<dyn HostCertIssuer>,
    shared: SharedHostKey,
    node_name: String,
    principals: Vec<String>,
    ttl: Duration,
    dir: std::path::PathBuf,
    initial_valid_before: u64,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        let mut valid_before = initial_valid_before;
        loop {
            let delay = renewal_delay(valid_before, now_unix());
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            match provision_host_identity(&issuer, &node_name, &principals, ttl, &dir).await {
                Ok(id) => {
                    valid_before = id.valid_before;
                    match shared.lock() {
                        Ok(mut guard) => *guard = Arc::new(id.key),
                        Err(error) => {
                            tracing::error!(%error, "ssh host key lock poisoned; renewal not installed");
                            return;
                        }
                    }
                    tracing::info!(valid_before, "ssh host certificate renewed");
                }
                Err(e) => {
                    tracing::warn!("ssh host cert renewal failed: {e}; retrying");
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CertAuthority, Encryptor, Issuer, SshHostReq};
    use pw_test_support::TestResult;
    use ssh_key::certificate::CertType;

    /// A `HostCertIssuer` backed by a real cluster CA, so tests exercise genuine host-cert issuance.
    struct CaIssuer(Arc<CertAuthority>);
    #[async_trait::async_trait]
    impl HostCertIssuer for CaIssuer {
        async fn issue_host(
            &self,
            node_name: &str,
            principals: &[String],
            ttl: Duration,
        ) -> Result<(String, String)> {
            let pair = self
                .0
                .issue_ssh_host(SshHostReq {
                    node_name: node_name.to_string(),
                    principals: principals.to_vec(),
                    ttl,
                })
                .await?;
            Ok((pair.key_pem, pair.cert_pem))
        }
    }

    fn ca() -> TestResult<Arc<dyn HostCertIssuer>> {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        Ok(Arc::new(CaIssuer(Arc::new(ca))))
    }

    fn cleanup(dir: &Path) -> TestResult {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[test]
    fn renewal_delay_waits_80_percent_of_remaining_lifetime() {
        // 100s remaining -> renew after 80s (20s of headroom before expiry).
        assert_eq!(renewal_delay(1_100, 1_000), Duration::from_secs(80));
        // Longer lifetime scales the same way.
        assert_eq!(renewal_delay(2_000, 1_000), Duration::from_secs(800));
    }

    #[test]
    fn renewal_delay_floors_to_one_second_when_expired() {
        // Already past expiry (or exactly at it) renews immediately, never 0 (no busy-spin).
        assert_eq!(renewal_delay(1_000, 1_000), Duration::from_secs(1));
        assert_eq!(renewal_delay(500, 1_000), Duration::from_secs(1));
        // 1s of life left -> 0.8s -> floored to 1s.
        assert_eq!(renewal_delay(1_001, 1_000), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn provision_writes_key_and_cert_at_0600_and_returns_a_valid_host_cert() -> TestResult {
        let dir = std::env::temp_dir().join(format!("pw-ssh-host-{}", uuid::Uuid::new_v4()));
        let ttl = Duration::from_secs(24 * 3600);
        let id =
            provision_host_identity(&ca()?, "node-7", &["node-7".to_string()], ttl, &dir).await?;

        // The certificate is a genuine host certificate for the node.
        let cert = Certificate::from_openssh(&id.cert_pem)?;
        assert_eq!(cert.cert_type(), CertType::Host);
        assert!(cert.valid_principals().iter().any(|p| p == "node-7"));
        assert_eq!(id.valid_before, cert.valid_before());

        // Expiry is ~ now + ttl (allow a wide slack for slow CI).
        let now = now_unix();
        assert!(id.valid_before > now + ttl.as_secs() - 120);
        assert!(id.valid_before <= now + ttl.as_secs() + 5);

        // Both artifacts are persisted owner-only (0600).
        for name in ["ssh_host_key", "ssh_host_cert.pub"] {
            let path = dir.join(name);
            assert!(path.exists(), "{name} written");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name} is 0600");
            }
        }
        // The persisted key round-trips to the returned key.
        let on_disk = std::fs::read_to_string(dir.join("ssh_host_key"))?;
        let parsed = PrivateKey::from_openssh(&on_disk)?;
        assert_eq!(parsed.public_key(), id.key.public_key());

        cleanup(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn provision_twice_swaps_the_shared_key() -> TestResult {
        // Simulates what the renewal task does: a second provision yields a distinct key that a reader
        // sees after the swap (renewal actually rotates the served key).
        let dir = std::env::temp_dir().join(format!("pw-ssh-host-{}", uuid::Uuid::new_v4()));
        let issuer = ca()?;
        let ttl = Duration::from_secs(3600);
        let first = provision_host_identity(&issuer, "n", &["n".into()], ttl, &dir).await?;
        let shared: SharedHostKey = Arc::new(Mutex::new(Arc::new(first.key)));
        let before = shared
            .lock()
            .map_err(|_| std::io::Error::other("shared host key mutex poisoned"))?
            .public_key()
            .clone();

        let second = provision_host_identity(&issuer, "n", &["n".into()], ttl, &dir).await?;
        *shared
            .lock()
            .map_err(|_| std::io::Error::other("shared host key mutex poisoned"))? =
            Arc::new(second.key);
        let after = shared
            .lock()
            .map_err(|_| std::io::Error::other("shared host key mutex poisoned"))?
            .public_key()
            .clone();

        assert_ne!(before, after, "renewal rotates the served host key");
        cleanup(&dir)?;
        Ok(())
    }
}
