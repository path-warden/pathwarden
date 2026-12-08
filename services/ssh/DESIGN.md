# pw-ssh — Design

## Purpose

SSH certificate authentication, command execution, PTY sessions, and joined process cleanup. A successful certificate check is necessary but not sufficient for admission: live use also requires a `SessionGuard` backed by current source authority.

## Public boundaries

- `validate_user_cert` checks signature, trusted CA, validity, user-certificate type, and the requested login's membership in the certificate principals.
- `check_ip_pin` checks a certificate's source-address restriction against a supplied source address.
- `OsIdentityResolver` resolves trusted NSS account data and prepares an exec or shell launch. `PreparedCommand` captures output or supplies the server's piped/PTY launcher; callers cannot construct unchecked account fields.
- `server::parse_ssh_ca_pubkeys` parses the trusted OpenSSH CA keys.
- `server::serve_ssh_session` takes the stream, host key, trusted CA keys, recorder, target, lock store, and shared `SessionRuntime`.
- `server::serve_ssh_session_with_parent` takes an existing parent `SessionGuard` instead of a local lock store. The guest relay uses this boundary.

The russh handler is private. There is no production unguarded `serve_ssh` entry point.

## Authentication and admission

`pw_identity::ssh::run_ssh` derives an immutable `AuthContext` from the authenticated SSH exchange. Certificate bytes alone do not establish key possession. Raw public keys are rejected; CA trust, certificate kind, validity, and principal checks remain mandatory.

The handler sends the authenticated context to the serving owner and waits for an admission permit before accepting authentication. Direct admission requires a nonempty CA-signed `authority@pathwarden` extension containing the issuance authority conditions. The CA encodes the original issuance conditions in this extension. The serving owner adds fresh subject-lock checks and enrolls the guard before releasing the permit. A legacy certificate without signed authority is refused rather than admitted without revocation coverage.

For a parent-owned session, the inner SSH authentication retains the original source binding and subject. `restrict_to` narrows the guard to the inner context; effective expiry cannot exceed either credential's expiry. A long-lived outer TLS credential cannot extend a short-lived inner SSH credential.

Issuance is fenced in `crates/credentials/src/authority.rs`: every user principal must be in the verified source's `logins` trait. An empty request defaults only to the source username and still requires that login policy; missing policy denies. Host principals must exactly match the verified node name and node-role identity, without wildcard/alias expansion or an app-relay catalog dependency.

Client environment requests are rejected, PTY TERM is validated, and no SSH subsystem is currently enabled. Subsystem requests fail closed.

## Ownership and stopping

The runtime owns the SSH driver. A connection owner retains its revocable I/O and all command/PTY resources. The guard owns connection cleanup, including driver termination and joining every registered resource task. Cancellation from source expiry, a subject lock, signed-authority change, backend continuity failure, or runtime shutdown stops live use. A stopped acknowledgement is not published until cleanup succeeds.

Every command and shell runs in a dedicated session/process group. Interactive job-control children may have different process groups, so `ProcessGroup` tracks the owned session. It preserves the unreaped leader's identity, uses pidfds and membership rechecks when signalling descendants, and reaps adopted children before the leader. Linux subreaper mode permits orphaned descendants to be reaped. Membership comes from `/proc/<pid>/stat`, including legitimate zero group/session values on kernel threads; a task disappearing during the procfs read is treated as already gone. Cancellation also handles the interval before the non-PTY `setsid` launcher establishes its session.

The shared launcher requires Linux, Bash, util-linux `setpriv`/`setsid`, coreutils `env`, and valid NSS account/group data. The host-default resolver refuses root accounts. The explicitly threaded `OsIdentityResolver::isolated_guest` policy permits namespace-local guest root only inside an isolated guest; it does not relax certificate-principal authorization, account/home/shell/group validation, or the mandatory launch-audit gate. The launcher closes inherited descriptors above stderr, clears the bootstrap environment, applies explicit UID/GID/supplementary groups and empty ambient/inheritable capabilities, then enters the account's home under the new identity. Only account-derived HOME/SHELL/USER/LOGNAME, fixed PATH, and validated PTY TERM enter the authorized shell. Missing utilities, account/group data, inaccessible home, invalid shell, or privilege-transition failure cannot fall back to the daemon identity. PTYs use `pty-process` 0.5.3's owned slave handle and `O_NOCTTY` parent open.

This is OS identity isolation and owned-session cleanup, not a filesystem sandbox. Descendants deliberately creating a different session are outside the owned-session contract. The pathway agent consumes this same launcher through `serve_ssh_session_with_parent`, explicitly threads the isolated-guest resolver, and guest images without its prerequisites fail closed.

## Recording

Every launch requires durable `ssh.launch.authorized` acceptance containing the source session, actor, resolved account, UID/GID, and authorized outcome; commands and environment secrets are excluded. Forwarded launches wait for the source owner's audit acknowledgement. This gate applies even with transcript recording disabled. Strict recording-start failure refuses execution; recording-write failure cancels the owned process. Exec, PTY shell, and non-PTY shell retain distinct recording kinds (`ssh-exec`, `ssh-pty`, `ssh-shell`). Execution errors remain errors rather than fabricated output.

## Verification

Run `bash scripts/run-ssh-os-integration.sh` for the A03 isolated-host qualification. It compiles and runs the real SSH tests as a root daemon with private NSS files and Alice/Bob homes, no network, a read-only root and host `/usr`, and only the capabilities required to set up and drop identity. Both accounts exercise exec and shell with/without PTY, exact real/effective/saved IDs and groups, private-file denial, clean environment/capabilities/descriptors, startup-script isolation, and mandatory audit without recording. Negative runs remove UID/GID capabilities or `setpriv`, and use missing accounts/groups, inaccessible home, invalid shell, and root login. No fixture accounts or private files are created on the host.

Real russh authentication covers untrusted CA/principal/expiry/host rejection and missing signed authority. Live PTY tests start a shell, nested job, and grandchild, then verify all are reaped after source-subject locking, signed-authority mutation, or backend closure. A real mutual-TLS parent fixture proves inner SSH expiry stops those jobs while the parent credential remains valid. This host fixture does not claim the actual guest qualification required by T26/T29.

Process cleanup also tolerates an unrelated process whose kernel-truncated name is not UTF-8.
The regression starts that real process and exercises command completion; ownership parsing
decodes only the numeric procfs suffix, not arbitrary process-name bytes.
