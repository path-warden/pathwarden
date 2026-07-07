//! SSH access service: user-certificate validation, IP pinning, and command execution
//! (design.md §3.7; Requirement 11).
//!
//! This crate implements the security-critical, host-side access decisions for SSH node access. A
//! presented user certificate is validated against the cluster SSH CA ([`validate_user_cert`]): the
//! certificate signature is checked, the validity window and signing CA are verified via
//! `validate_at`, the certificate must be a *user* certificate, and the requested OS login must be
//! one of its `valid_principals`. Source-address pinning is enforced by [`check_ip_pin`]. Authorized
//! sessions run commands via [`run_command`].
//!
//! These are the parity-critical decisions; the interactive `russh` server handler composes them
//! (auth_publickey → [`validate_user_cert`] + [`check_ip_pin`], exec → [`run_command`], with
//! `session.start`/`session.end` audit).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod host;
pub mod server;

use pw_errs::{Error, Result};
use ssh_key::certificate::CertType;
use ssh_key::{Certificate, HashAlg, PublicKey};

/// Validate a presented SSH **user** certificate against the cluster SSH CA(s) and requested login.
///
/// Returns a specific `AccessDenied` reason on each failure so the caller can emit a precise
/// `access.denied` audit event.
pub fn validate_user_cert(
    cert: &Certificate,
    ca_pubkeys: &[PublicKey],
    login: &str,
    now_unix: u64,
) -> Result<()> {
    // The certificate's own signature must verify.
    cert.verify_signature()
        .map_err(|_| Error::access_denied("cert_invalid"))?;

    // Validity window + signed by a trusted CA fingerprint.
    let fingerprints: Vec<_> = ca_pubkeys
        .iter()
        .map(|k| k.fingerprint(HashAlg::Sha256))
        .collect();
    cert.validate_at(now_unix, &fingerprints)
        .map_err(|_| Error::access_denied("cert_untrusted_or_expired"))?;

    if cert.cert_type() != CertType::User {
        return Err(Error::access_denied("not_a_user_cert"));
    }

    if !cert.valid_principals().iter().any(|p| p == login) {
        return Err(Error::access_denied("login_not_permitted"));
    }

    Ok(())
}

/// Enforce source-address pinning. If the certificate carries a `source-address` critical option,
/// `source_ip` must appear in its comma-separated list; otherwise pinning is not in effect.
pub fn check_ip_pin(cert: &Certificate, source_ip: &str) -> Result<()> {
    for (name, value) in cert.critical_options().iter() {
        if name == "source-address" {
            let allowed = value.split(',').any(|a| a.trim() == source_ip);
            if !allowed {
                return Err(Error::access_denied("ip_pinning_mismatch"));
            }
        }
    }
    Ok(())
}

/// Run `command` for an authorized `login`, returning its stdout and exit code.
///
/// The command runs under the current process user in this port; a production deployment drops
/// privileges to `login` (setuid/setgid) before exec. `login` is retained for audit correlation.
pub async fn run_command(login: &str, command: &str) -> Result<(Vec<u8>, i32)> {
    let _ = login;
    let output = tokio::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .output()
        .await
        .map_err(|e| Error::internal(format!("exec: {e}")))?;
    let code = output.status.code().unwrap_or(-1);
    Ok((output.stdout, code))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ssh_key::certificate::Builder;
    use ssh_key::rand_core::OsRng;
    use ssh_key::{Algorithm, PrivateKey};

    struct Ca {
        key: PrivateKey,
    }
    impl Ca {
        fn new() -> Self {
            Ca {
                key: PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap(),
            }
        }
        fn pubkey(&self) -> PublicKey {
            self.key.public_key().clone()
        }
        fn issue(
            &self,
            principals: &[&str],
            cert_type: CertType,
            valid_after: u64,
            valid_before: u64,
            source_address: Option<&str>,
        ) -> Certificate {
            let subject = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
            let mut b = Builder::new_with_random_nonce(
                &mut OsRng,
                subject.public_key(),
                valid_after,
                valid_before,
            )
            .unwrap();
            b.cert_type(cert_type).unwrap();
            b.key_id("test").unwrap();
            for p in principals {
                b.valid_principal(*p).unwrap();
            }
            if let Some(addr) = source_address {
                b.critical_option("source-address", addr).unwrap();
            }
            b.sign(&self.key).unwrap()
        }
    }

    const NOW: u64 = 1_900_000_000;

    #[test]
    fn valid_cert_for_listed_login_passes() {
        let ca = Ca::new();
        let cert = ca.issue(&["alice", "root"], CertType::User, NOW - 60, NOW + 3600, None);
        assert!(validate_user_cert(&cert, &[ca.pubkey()], "alice", NOW).is_ok());
    }

    #[test]
    fn login_not_in_principals_is_denied() {
        let ca = Ca::new();
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, None);
        let err = validate_user_cert(&cert, &[ca.pubkey()], "root", NOW).unwrap_err();
        assert_eq!(err.to_string(), "access denied: login_not_permitted");
    }

    #[test]
    fn cert_from_untrusted_ca_is_denied() {
        let ca = Ca::new();
        let other = Ca::new();
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, None);
        let err = validate_user_cert(&cert, &[other.pubkey()], "alice", NOW).unwrap_err();
        assert_eq!(err.to_string(), "access denied: cert_untrusted_or_expired");
    }

    #[test]
    fn expired_cert_is_denied() {
        let ca = Ca::new();
        let cert = ca.issue(&["alice"], CertType::User, NOW - 7200, NOW - 3600, None);
        let err = validate_user_cert(&cert, &[ca.pubkey()], "alice", NOW).unwrap_err();
        assert_eq!(err.to_string(), "access denied: cert_untrusted_or_expired");
    }

    #[test]
    fn host_cert_rejected_as_user_cert() {
        let ca = Ca::new();
        let cert = ca.issue(&["node1"], CertType::Host, NOW - 60, NOW + 3600, None);
        let err = validate_user_cert(&cert, &[ca.pubkey()], "node1", NOW).unwrap_err();
        assert_eq!(err.to_string(), "access denied: not_a_user_cert");
    }

    #[test]
    fn ip_pin_allows_matching_source() {
        let ca = Ca::new();
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, Some("10.0.0.5"));
        assert!(check_ip_pin(&cert, "10.0.0.5").is_ok());
    }

    #[test]
    fn ip_pin_rejects_mismatched_source() {
        let ca = Ca::new();
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, Some("10.0.0.5"));
        let err = check_ip_pin(&cert, "10.0.0.9").unwrap_err();
        assert_eq!(err.to_string(), "access denied: ip_pinning_mismatch");
    }

    #[test]
    fn no_pin_allows_any_source() {
        let ca = Ca::new();
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, None);
        assert!(check_ip_pin(&cert, "203.0.113.7").is_ok());
    }

    #[tokio::test]
    async fn run_command_captures_stdout_and_exit() {
        let (out, code) = run_command("alice", "echo hello pathwarden").await.unwrap();
        assert_eq!(out, b"hello pathwarden\n");
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn run_command_reports_nonzero_exit() {
        let (_out, code) = run_command("alice", "exit 3").await.unwrap();
        assert_eq!(code, 3);
    }
}
