//! SSH access service: user-certificate validation, IP pinning, and command execution
//! (design.md §3.7; Requirement 11).
//!
//! This crate implements the security-critical, host-side access decisions for SSH node access. A
//! presented user certificate is validated against the cluster SSH CA ([`validate_user_cert`]): the
//! certificate signature is checked, the validity window and signing CA are verified via
//! `validate_at`. Only user certificates listing the requested OS login are accepted.
//! [`OsIdentityResolver`] prepares a fail-closed identity transition; [`PreparedCommand`] is shared
//! by piped and PTY exec/shell requests.
//!
//! The server binds child lifetime to session authority and audits each resolved account before
//! user code starts, independently of output recording.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod host;
mod process;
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

/// Immutable account metadata resolved through the host's NSS database.
#[derive(Clone, Debug)]
pub struct ResolvedAccount {
    name: String,
    uid: u32,
    gid: u32,
    home: std::path::PathBuf,
    shell: std::path::PathBuf,
    groups: Vec<u32>,
}

impl ResolvedAccount {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn uid(&self) -> u32 {
        self.uid
    }
    pub fn gid(&self) -> u32 {
        self.gid
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OsIdentityResolver {
    allow_guest_root: bool,
}

impl OsIdentityResolver {
    /// Guest-local account policy. Only use inside an isolated guest; certificate
    /// principal authorization, account setup and mandatory audit still apply.
    pub const fn isolated_guest() -> Self {
        Self { allow_guest_root: true }
    }

    pub fn resolve(&self, login: &str) -> Result<ResolvedAccount> {
        use nix::unistd::{getgrouplist, Group, User};
        use std::ffi::CString;
        if login.is_empty()
            || login.len() > 256
            || login.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(Error::access_denied("invalid login"));
        }
        let user = User::from_name(login)
            .map_err(Error::unavailable)?
            .ok_or_else(|| Error::access_denied("account not found"))?;
        if user.name != login || (user.uid.as_raw() == 0 && !self.allow_guest_root) {
            return Err(Error::access_denied("account is not eligible"));
        }
        if !user.dir.is_absolute() || !user.dir.is_dir() {
            return Err(Error::access_denied("account home is invalid"));
        }
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        if !user.shell.is_absolute() || !user.shell.is_file() {
            return Err(Error::access_denied("account shell is invalid"));
        }
        #[cfg(unix)]
        if std::fs::metadata(&user.shell)
            .map_err(Error::unavailable)?
            .permissions()
            .mode()
            & 0o111
            == 0
        {
            return Err(Error::access_denied("account shell is not executable"));
        }
        Group::from_gid(user.gid)
            .map_err(Error::unavailable)?
            .ok_or_else(|| Error::access_denied("primary group is unavailable"))?;
        let name = CString::new(user.name.as_str())
            .map_err(|_| Error::access_denied("invalid account name"))?;
        let mut groups = Vec::new();
        for gid in getgrouplist(&name, user.gid).map_err(Error::unavailable)? {
            if gid == user.gid {
                continue;
            }
            Group::from_gid(gid)
                .map_err(Error::unavailable)?
                .ok_or_else(|| Error::access_denied("supplementary group is unavailable"))?;
            groups.push(gid.as_raw());
        }
        Ok(ResolvedAccount {
            name: user.name,
            uid: user.uid.as_raw(),
            gid: user.gid.as_raw(),
            home: user.dir,
            shell: user.shell,
            groups,
        })
    }

    pub fn prepare_exec(&self, account: ResolvedAccount, command: &str) -> Result<PreparedCommand> {
        PreparedCommand::new(account, Some(command.to_owned()), None)
    }
    pub fn prepare_shell(
        &self,
        account: ResolvedAccount,
        term: Option<&str>,
    ) -> Result<PreparedCommand> {
        PreparedCommand::new(account, None, term)
    }
}

pub struct PreparedCommand {
    account: ResolvedAccount,
    command: Option<String>,
    term: Option<String>,
}

impl PreparedCommand {
    fn new(account: ResolvedAccount, command: Option<String>, term: Option<&str>) -> Result<Self> {
        if command
            .as_deref()
            .is_some_and(|value| value.as_bytes().contains(&0))
        {
            return Err(Error::access_denied("command contains NUL"));
        }
        let term = term.map(validate_term).transpose()?;
        Ok(Self {
            account,
            command,
            term,
        })
    }
    pub fn with_terminal(mut self, term: &str) -> Result<Self> {
        self.term = Some(validate_term(term)?);
        Ok(self)
    }
    pub fn account(&self) -> &ResolvedAccount {
        &self.account
    }

    fn args(&self) -> Vec<std::ffi::OsString> {
        use std::ffi::OsString;
        let groups = if self.account.groups.is_empty() {
            "--clear-groups".to_owned()
        } else {
            format!(
                "--groups={}",
                self.account
                    .groups
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let assignment = |name: &str, value: &std::ffi::OsStr| {
            let mut result = OsString::from(name);
            result.push("=");
            result.push(value);
            result
        };
        let mut args = vec![
            OsString::from("--reuid"),
            self.account.uid.to_string().into(),
            OsString::from("--regid"),
            self.account.gid.to_string().into(),
            groups.into(),
            OsString::from("--reset-env"),
            OsString::from("--ambient-caps=-all"),
            OsString::from("--inh-caps=-all"),
            OsString::from("/usr/bin/env"),
            OsString::from("-i"),
            OsString::from("--chdir"),
            self.account.home.clone().into(),
            assignment("HOME", self.account.home.as_os_str()),
            assignment("SHELL", self.account.shell.as_os_str()),
            assignment("USER", std::ffi::OsStr::new(&self.account.name)),
            assignment("LOGNAME", std::ffi::OsStr::new(&self.account.name)),
            OsString::from("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ];
        if let Some(term) = &self.term {
            args.push(format!("TERM={term}").into());
        }
        args.push(self.account.shell.clone().into());
        if let Some(command) = &self.command {
            args.push(OsString::from("-c"));
            args.push(command.into());
        }
        args
    }

    pub async fn run(self, cancel: tokio_util::sync::CancellationToken) -> Result<(Vec<u8>, i32)> {
        use tokio::io::AsyncReadExt;
        let changed = process::ProcessGroup::notifications()?;
        let mut child = self.spawn_inner(true, false)?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::internal("missing SSH stdout"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| Error::internal("missing SSH stderr"))?;
        let group = process::ProcessGroup::new(child, changed)?;
        let mut output = Vec::new();
        let read = stdout.read_to_end(&mut output);
        let mut sink = tokio::io::sink();
        let errors = tokio::io::copy(&mut stderr, &mut sink);
        let (status, out, err) = tokio::join!(group.wait(cancel), read, errors);
        let status = status?;
        out.map_err(Error::unavailable)?;
        err.map_err(Error::unavailable)?;
        Ok((output, status.code().unwrap_or(-1)))
    }
    pub(crate) fn spawn_stdio(&self) -> Result<tokio::process::Child> {
        self.spawn_inner(true, true)
    }
    pub(crate) fn spawn_pty(&self, pts: pty_process::Pts) -> Result<tokio::process::Child> {
        pty_process::Command::new("/usr/bin/bash")
            .env_clear()
            .args([
                "--noprofile",
                "--norc",
                "-c",
                FD_CLEANUP,
                "--",
                "/usr/bin/setpriv",
            ])
            .args(self.args())
            .spawn(pts)
            .map_err(Error::unavailable)
    }
    fn spawn_inner(&self, captured: bool, piped_stdin: bool) -> Result<tokio::process::Child> {
        let mut command = tokio::process::Command::new("/usr/bin/setsid");
        command
            .env_clear()
            .args([
                "/usr/bin/bash",
                "--noprofile",
                "--norc",
                "-c",
                FD_CLEANUP,
                "--",
                "/usr/bin/setpriv",
            ])
            .args(self.args());
        command.stdin(if piped_stdin {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        });
        if captured {
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
        }
        command
            .kill_on_drop(true)
            .spawn()
            .map_err(Error::unavailable)
    }
}

// Fixed trusted shell prelude: only validated decimal descriptor names are interpolated into eval;
// all user-controlled command data remains a separate positional argument to exec "$@".
const FD_CLEANUP: &str = r#"for fd in /proc/self/fd/*; do n=${fd##*/}; case "$n" in 0|1|2) ;; ''|*[!0-9]*) exit 127;; *) eval "exec ${n}>&-" || exit 127;; esac; done; exec "$@""#;

pub(crate) fn validate_term(term: &str) -> Result<String> {
    if term.is_empty()
        || term.len() > 64
        || !term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    {
        return Err(Error::access_denied("invalid terminal type"));
    }
    Ok(term.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use ssh_key::certificate::Builder;
    use ssh_key::{Algorithm, PrivateKey};

    struct Ca {
        key: PrivateKey,
    }
    impl Ca {
        fn new() -> TestResult<Self> {
            Ok(Ca {
                key: PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?,
            })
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
        ) -> TestResult<Certificate> {
            let subject = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
            let mut b = Builder::new_with_random_nonce(
                &mut rand::rng(),
                subject.public_key(),
                valid_after,
                valid_before,
            )?;
            b.cert_type(cert_type)?;
            b.key_id("test")?;
            for p in principals {
                b.valid_principal(*p)?;
            }
            if let Some(addr) = source_address {
                b.critical_option("source-address", addr)?;
            }
            Ok(b.sign(&self.key)?)
        }
    }

    fn error_text<T>(result: Result<T>) -> TestResult<String> {
        match result {
            Err(error) => Ok(error.to_string()),
            Ok(_) => Err(std::io::Error::other("operation unexpectedly succeeded").into()),
        }
    }

    const NOW: u64 = 1_900_000_000;

    #[test]
    fn valid_cert_for_listed_login_passes() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(
            &["alice", "root"],
            CertType::User,
            NOW - 60,
            NOW + 3600,
            None,
        )?;
        assert!(validate_user_cert(&cert, &[ca.pubkey()], "alice", NOW).is_ok());
        Ok(())
    }

    #[test]
    fn login_not_in_principals_is_denied() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, None)?;
        assert_eq!(
            error_text(validate_user_cert(&cert, &[ca.pubkey()], "root", NOW))?,
            "access denied: login_not_permitted"
        );
        Ok(())
    }

    #[test]
    fn cert_from_untrusted_ca_is_denied() -> TestResult {
        let ca = Ca::new()?;
        let other = Ca::new()?;
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, None)?;
        assert_eq!(
            error_text(validate_user_cert(&cert, &[other.pubkey()], "alice", NOW))?,
            "access denied: cert_untrusted_or_expired"
        );
        Ok(())
    }

    #[test]
    fn expired_cert_is_denied() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(&["alice"], CertType::User, NOW - 7200, NOW - 3600, None)?;
        assert_eq!(
            error_text(validate_user_cert(&cert, &[ca.pubkey()], "alice", NOW))?,
            "access denied: cert_untrusted_or_expired"
        );
        Ok(())
    }

    #[test]
    fn host_cert_rejected_as_user_cert() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(&["node1"], CertType::Host, NOW - 60, NOW + 3600, None)?;
        assert_eq!(
            error_text(validate_user_cert(&cert, &[ca.pubkey()], "node1", NOW))?,
            "access denied: not_a_user_cert"
        );
        Ok(())
    }

    #[test]
    fn ip_pin_allows_matching_source() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(
            &["alice"],
            CertType::User,
            NOW - 60,
            NOW + 3600,
            Some("10.0.0.5"),
        )?;
        assert!(check_ip_pin(&cert, "10.0.0.5").is_ok());
        Ok(())
    }

    #[test]
    fn ip_pin_rejects_mismatched_source() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(
            &["alice"],
            CertType::User,
            NOW - 60,
            NOW + 3600,
            Some("10.0.0.5"),
        )?;
        assert_eq!(
            error_text(check_ip_pin(&cert, "10.0.0.9"))?,
            "access denied: ip_pinning_mismatch"
        );
        Ok(())
    }

    #[test]
    fn no_pin_allows_any_source() -> TestResult {
        let ca = Ca::new()?;
        let cert = ca.issue(&["alice"], CertType::User, NOW - 60, NOW + 3600, None)?;
        assert!(check_ip_pin(&cert, "203.0.113.7").is_ok());
        Ok(())
    }

    #[test]
    fn resolver_rejects_absent_account() -> TestResult {
        assert!(OsIdentityResolver::default()
            .resolve("pw-no-such-account-9f2c")
            .is_err());
        Ok(())
    }

    #[test]
    fn resolver_rejects_root_account() -> TestResult {
        assert!(OsIdentityResolver::default().resolve("root").is_err());
        Ok(())
    }

    #[test]
    fn guest_root_policy_does_not_relax_host_or_account_validation() -> TestResult {
        let guest = OsIdentityResolver::isolated_guest();
        let root = guest.resolve("root")?;
        assert_eq!(root.uid(), 0);
        assert_eq!(root.name(), "root");
        assert!(guest.resolve("pw-no-such-account-9f2c").is_err());
        assert!(guest.resolve("root\n").is_err());
        assert!(OsIdentityResolver::default().resolve("root").is_err());
        Ok(())
    }

    #[test]
    fn prepare_rejects_unsafe_term() -> TestResult {
        assert!(validate_term("x\nTERM").is_err());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires the isolated NSS fixture account"]
    async fn prepared_exec_runs_as_fixture_account() -> TestResult {
        let resolver = OsIdentityResolver::default();
        let account = resolver.resolve("alice")?;
        let command = resolver.prepare_exec(account, "id -u")?;
        let (output, code) = command
            .run(tokio_util::sync::CancellationToken::new())
            .await?;
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8_lossy(&output).trim(), "1001");
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires the isolated NSS fixture account"]
    async fn prepared_exec_preserves_unrelated_non_utf8_named_process() -> TestResult {
        use std::os::unix::ffi::OsStrExt;
        let directory = std::env::temp_dir().join(format!("pw-ssh-proc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory)?;
        let executable = directory.join(std::ffi::OsStr::from_bytes(b"ssh-proc-\xff"));
        std::fs::copy("/usr/bin/sleep", &executable)?;
        let mut unrelated = tokio::process::Command::new(&executable)
            .arg("60")
            .kill_on_drop(true)
            .spawn()?;
        let outcome = async {
            let pid = unrelated
                .id()
                .ok_or_else(|| Error::unavailable("missing process identity"))?;
            let name = tokio::fs::read(format!("/proc/{pid}/comm"))
                .await
                .map_err(Error::unavailable)?;
            let resolver = OsIdentityResolver::default();
            let command = resolver.prepare_exec(resolver.resolve("alice")?, "id -u")?;
            let result = command
                .run(tokio_util::sync::CancellationToken::new())
                .await?;
            Ok::<_, Error>((name, result))
        }
        .await;
        let survived = unrelated.try_wait()?.is_none();
        unrelated.kill().await?;
        std::fs::remove_dir_all(&directory)?;
        let (name, (output, code)) = outcome?;
        assert!(name.contains(&0xff));
        assert!(
            survived,
            "SSH cleanup killed a process outside its owned session"
        );
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8_lossy(&output).trim(), "1001");
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires isolated failure fixture and PW_SSH_FAILURE_LOGIN"]
    async fn failed_account_setup_never_runs_user_code() -> TestResult {
        let login = std::env::var("PW_SSH_FAILURE_LOGIN")?;
        let marker = format!("/tmp/pw-ssh-failed-{}", uuid::Uuid::new_v4());
        let result = async {
            let resolver = OsIdentityResolver::default();
            let account = resolver.resolve(&login)?;
            resolver
                .prepare_exec(account, &format!("/usr/bin/touch {marker}"))?
                .run(tokio_util::sync::CancellationToken::new())
                .await
        }
        .await;
        assert!(
            !std::path::Path::new(&marker).exists(),
            "user code ran after failed setup"
        );
        if let Ok((_, code)) = result {
            assert_ne!(code, 0, "invalid setup was accepted");
        }
        Ok(())
    }
}
