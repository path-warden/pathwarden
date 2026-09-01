# pw-ssh — Design

## Purpose
The SSH access service (`pw-ssh`) implements the host-side, security-critical access decisions for SSH
node access. A presented SSH **user** certificate is validated against the cluster SSH CA, the
requested OS login must be one of the cert's principals, and optional source-address pinning is
enforced. Authorized sessions can run one-shot commands or get an interactive `/bin/sh` in a PTY. The
crate exposes the validation/exec primitives directly (the parity-critical, unit-tested decisions) and
a `russh`-based server handler that composes them over the wire.

## Public API

### `lib.rs`
- `pub fn validate_user_cert(cert: &Certificate, ca_pubkeys: &[PublicKey], login: &str, now_unix: u64) -> Result<()>` — the security-critical decision.
- `pub fn check_ip_pin(cert: &Certificate, source_ip: &str) -> Result<()>` — enforce the `source-address` critical option.
- `pub async fn run_command(login: &str, command: &str) -> Result<(Vec<u8>, i32)>` — run a command, returning `(stdout, exit_code)`.

### `server.rs`
- `pub fn parse_ssh_ca_pubkeys(openssh: &[String]) -> Result<Vec<PublicKey>>` — parse CA pubkeys from OpenSSH `authorized_keys` strings.
- `pub struct SshAccessHandler { /* ca_pubkeys, login, shells */ }` — `pub fn new(ca_pubkeys: Arc<Vec<PublicKey>>) -> Self`; implements `russh::server::Handler` (`type Error = russh::Error`).
- `pub async fn serve_ssh<R>(stream: R, host_key: PrivateKey, ca_pubkeys: Vec<PublicKey>) -> Result<()> where R: AsyncRead + AsyncWrite + Unpin + Send + 'static`.

## Architecture & Implementation

### Certificate validation — `validate_user_cert` (security-critical)
This is the trust decision and is unit-tested directly. In order:
1. **`cert.verify_signature()`** — the certificate's own signature must verify; failure →
   `AccessDenied("cert_invalid")`.
2. **`cert.validate_at(now_unix, &fingerprints)`** — checks the validity window *and* that the cert is
   signed by a trusted CA, where `fingerprints` are the SHA-256 fingerprints
   (`PublicKey::fingerprint(HashAlg::Sha256)`) of the supplied `ca_pubkeys`. Failure →
   `AccessDenied("cert_untrusted_or_expired")` (covers both untrusted-CA and expired).
3. **`cert.cert_type() != CertType::User`** → `AccessDenied("not_a_user_cert")` — a host cert is never
   accepted as a user cert.
4. **Login authorization** — the requested `login` must appear in `cert.valid_principals()`, else
   `AccessDenied("login_not_permitted")`.

Each failure returns a distinct `AccessDenied` reason string so the caller can emit a precise
`access.denied` audit event.

### Source-address pinning — `check_ip_pin`
Iterates `cert.critical_options()`. If a `source-address` option is present, `source_ip` must match one
of its comma-separated, trimmed entries, else `AccessDenied("ip_pinning_mismatch")`. If no
`source-address` option is present, pinning is not in effect and any source is allowed.

### Command execution — `run_command`
Spawns `/bin/sh -c <command>` via `tokio::process::Command`, returning captured stdout and the exit
code (`-1` if the process reported none). The `login` argument is currently unused for privilege
dropping (retained for audit correlation); a production deployment drops privileges (setuid/setgid) to
`login` before exec. Spawn failures → `Error::internal`.

### russh access server — `server.rs`
`SshAccessHandler` is per-connection state: the shared `ca_pubkeys`, the authenticated `login` (set on
successful cert auth), and a `HashMap<ChannelId, ShellSession>` of live interactive shells. A
`ShellSession` holds the PTY write half and the child process (kept alive for the session's lifetime).

Auth flow (russh first verifies the cert signature and key ownership itself):
- `auth_publickey_offered` → `Auth::Accept` so the client proceeds to send the signed certificate.
- `auth_publickey` (raw, non-certificate public keys) → always `reject()` — raw keys are never trusted.
- `auth_openssh_certificate(user, certificate)` → calls `validate_user_cert(certificate, ca_pubkeys,
  user, now_unix())`. On success records `self.login = user` and returns `Auth::Accept`; any error →
  `reject()` (`Auth::Reject { proceed_with_methods: None }`).

Session/exec flow:
- `channel_open_session` → `true`.
- `exec_request(channel, data, session)` → runs `run_command(&self.login, command)` (falling back to
  `("exec error\n", 1)` on error), then `channel_success`, writes stdout via `session.data`, sends
  `exit_status_request(code.max(0) as u32)`, `eof`, and `close`.

Interactive shell flow:
- `pty_request` → `channel_success` (terminal size is applied by the shell's controlling terminal).
- `shell_request` → `spawn_shell`: creates a `pty_process::Pty`, gets its `pts()`, spawns
  `pty_process::Command::new("/bin/sh")` against the pts, splits the PTY into reader/writer, stores the
  `ShellSession`, and spawns a task pumping PTY output to the channel (`handle.data`) until EOF/error
  (then `eof` + `close`). Success → `channel_success`, failure → `channel_failure`.
- `data(channel, data)` → forwards client keystrokes to the matching shell's PTY writer.
- `window_change_request` → accepted (no-op).
- `channel_close` → removes the `ShellSession` (dropping the PTY and its child).

`serve_ssh` builds a `russh::server::Config { keys: vec![host_key], .. }`, constructs an
`SshAccessHandler`, and runs the session via `russh::server::run_stream` until it ends. Start/session
errors → `Error::unavailable`.

## Key Design Decisions & Rationale
- **`validate_user_cert` is the trust boundary.** All four checks (signature, validity+trusted-CA,
  user-cert type, principal/login authorization) gate access, and each yields a distinct
  `AccessDenied` reason for precise auditing. This function — not the russh wire layer — is the
  parity-critical decision and is unit-tested directly.
- **Raw public keys are never accepted.** Only CA-signed certificates authenticate; `auth_publickey`
  hard-rejects, eliminating standing `authorized_keys` trust.
- **Host certs rejected as user certs.** Explicit `CertType::User` check prevents a node's host cert
  from being replayed for user login.
- **Source-address pinning.** Honoring the cert's `source-address` critical option ties a short-lived
  cert to an origin IP, limiting blast radius if a cert leaks. Absence means no restriction.
- **Per-channel PTY + child lifetime tied to the channel.** Shells are tracked by `ChannelId` and
  dropped on `channel_close`, so closing a channel reaps the child process.
- **`login` retained for audit even before privilege-drop is implemented.** Keeps the audit
  correlation contract stable for a production setuid/setgid deployment.

## Dependencies
- **Internal:** `pw-errs` (`Error`/`Result`), `pw-audit` (declared for `session.start`/`session.end` /
  `access.denied` audit events). Dev: `pw-ca` (issues SSH user certs for tests).
- **External:** `ssh-key` (`Certificate`, `PublicKey`, `PrivateKey`, `CertType`, `HashAlg`), `russh`
  (server handler + transport), `pty-process` (async PTY + `/bin/sh`), `tokio` (process + IO),
  `async-trait`, `tracing`. Dev: `rand`, `signature`, and `ssh-encoding` for the in-process
  OpenSSH-agent-compatible wire signer.

## Testing
- `lib.rs` (the security-critical decision, exercised directly): valid cert for a listed login passes;
  login not in principals → `login_not_permitted`; cert from an untrusted CA → `cert_untrusted_or_expired`;
  expired cert → `cert_untrusted_or_expired`; a host cert is rejected as a user cert → `not_a_user_cert`;
  IP pin allows a matching source, rejects a mismatched source, and absence allows any source;
  `run_command` captures stdout/exit and reports a nonzero exit.
- `server.rs`: `parse_ssh_ca_pubkeys` round-trips CA pubkeys from PEM. The mandatory, non-ignored
  wire tests use russh 0.62's external-signer certificate path (equivalent to an OpenSSH agent),
  authenticate a valid certificate, execute a command, and assert its output. A companion wire test
  rejects an untrusted CA, a login absent from the principals, an expired certificate, and a host
  identity presented as a user identity. This compatibility path avoids russh 0.62's broken inline
  `authenticate_openssh_cert` signer while retaining the complete client/server transport exchange.
