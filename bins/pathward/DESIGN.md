# pathward — Design

## Purpose
`pathward` is the pathwarden end-user CLI. A human user runs it to log in to a
cluster and obtain short-lived credentials for the resources they're entitled to:
application JWTs, SSH certificates, and Kubernetes TLS client certificates. It
stores credentials locally under `~/.pathward/keys/<cluster>/` and reads them back
to authenticate subsequent requests.

## CLI / Configuration
Built with `clap` (derive). Top-level `Cli`:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--proxy-addr <host:port>` | `127.0.0.1:443` | Verified proxy ingress; also `PATHWARD_PROXY_ADDR` |
| `--cluster <name>` | `pathwarden` | Key directory `~/.pathward/keys/<cluster>/` |
| `--operation-id <ID>` | optional | Resume a persisted, request-bound operation |

Enrollment requires `login --ca <PEM>` or `PATHWARD_ROOT_CA`. Authenticated commands
use stored CA roots and a client certificate/private key through `pw-authclient`.
There is no plaintext standalone Auth address or certificate-as-bearer fallback.

Subcommands (`Command`):

- `login --ca <PEM> [--token <t>] [--node-name <n>] [--browser]`
  - Token enrollment validates `JoinCtx`, persists the operation identity, and posts
    `/auth/v1/join` over verified TLS.
  - Success writes `tls-cert.pem` (0644), `tls-key.pem` (0600) and `tls-ca-cert.pem` (0644).
  - `--browser` selects browser approval through a pollable login token.
- `logout` and `profile cleanup` — remove the selected local key directory. Neither command revokes a server session or an issued certificate.
- `whoami` — parses the stored certificate and prints user, roles and cluster.
- `app --name <name>` — mTLS `POST /auth/v1/issue/jwt/app`; prints the operation ID and JWT.
- `ssh <USER@NODE>` — mTLS `POST /auth/v1/issue/ssh` for the requested login; writes
  `ssh-cert` (0644) and `ssh-key` (0600), then prints connection instructions.
- `kube` — mTLS `POST /kube/v1/kubeconfig`; writes a private `kubeconfig` (0600).
  `kube --proxy` instead runs the local proxy through the authenticated proxy tunnel.
- `cluster --cluster <name> --app <name> [--target-port <port>]` — requests
  `/auth/v1/issue/tls/cluster` for exactly one destination application and port
  (port defaults to `0`), then writes the returned non-renewable certificate and private key.
  Unscoped cluster credentials and cross-cluster SSH/Kubernetes requests are not supported.
- `pathway` — manage ephemeral Pathways for the calling user through verified mTLS to
  `/auth/v1/pathways*`. Create and delete persist a client operation identity before sending
  and transmit it as `Idempotency-Key`. Global `--operation-id` resumes the same request after
  an ambiguous transport result; changed action or request content is rejected locally.
  - `pathway create` — submits the selected backend, image, resources, network, egress and
    lease; prints the returned ID, status and backend. CLI help defines the resource options.
  - `pathway list` — lists owned Pathways.
  - `pathway get <ID>` — prints one Pathway's JSON.
  - `pathway get <ID> --headless` — for a role requiring delegated `Pathway:Read`, approve the
    displayed target and action digests in the originating browser session. The ephemeral
    requester key signs one read. The result is the Pathway JSON, not a reusable credential.
    Starting, polling and retrieving the result share a two-minute local deadline; an
    earlier server expiry shortens it. Ctrl-C while waiting requests cancellation.
    A timed-out result is not retried: the read may already have consumed the approval.
  - `pathway delete <ID>` — uses the durable delete operation and prints the acknowledged result.
-  `pathway ssh <ID> --route-cert <PEM> --route-key <PEM> [--login <user>] [--exec <command>]`
   opens an interactive, session-scoped approved SSH channel. It validates that the separately
   operator-issued certificate routes to exactly `pathway/<ID>`, performs nested verified TLS
   (`pathward-proxy-ssh-device` then `pathward-ssh-device-v1`), and starts OpenSSH with strict
   host-key checking. Shell and one exact exec request receive independent native approval
   bindings; no private key, proof, or command is placed on a command line or logged.

## Architecture & Implementation
`main()` runs `run().await`, printing the success message or `error: …` to
stderr, mapping to `ExitCode`.

`run()` parses the CLI, selects the per-cluster key directory, and constructs the
appropriate verified bootstrap or user-authenticated client for each command:

- **login (token):** posts the join token, parses `cert_pem`/`key_pem`/
  `ca_cert_pem` from the JSON, creates the key dir, and writes the three TLS
  files with the permissions above.
- **login (browser):** `browser_login` creates `/auth/v1/login_tokens` and prints the chooser URL
  or the named `--auth` connector URL. The CLI sends a signed PKCS#10 request, holds the private
  key in memory, and polls with a separate secret. Before installing the certificate and trust
  bundle it verifies that the public key matches. The private key does not travel through the browser.
- **whoami:** reads and parses the stored cert; prints the decoded identity.
- **app / ssh / kube / cluster issuance:** verified mTLS requests use a persisted
  operation ID and `Idempotency-Key`; successful responses are printed or written
  to the per-cluster credential directory.
- **pathway:** `pathway_command` uses the verified `user_client` with stored certificate,
  private key and CA roots. Reads call `authed_json`; create/delete call `prepare_operation`
  before `authed_json_operation`. The request-bound operation file and its held lock preserve
  retry identity across process/response loss. Empty successful delete responses become
  `Value::Null`; `ssh` returns instructions without making a network request.

Helpers extract typed response fields, read stored credentials with actionable errors,
and publish files by syncing an exclusively created temporary file, renaming it,
then syncing the parent directory.

## Key Design Decisions & Rationale
- **Per-cluster key directory.** `~/.pathward/keys/<cluster>/` lets one user hold
  credentials for multiple clusters side-by-side, keyed by `--cluster`.
- **Private files from creation.** Keys and kubeconfig are created with mode 0600
  before content is written; public certificates use 0644. Publication uses the
  synced temporary-file/rename path rather than write-then-chmod.
- **Verified transport.** Bootstrap pins explicit roots; authenticated requests also
  present the stored client certificate and key. A certificate alone is not a bearer secret.
- **Two login modes.** Token join is the simple/dev/automation path; `--browser`
  drives the production SSO/webauthn flow via a pollable login token, decoupling
  the CLI from the browser without a local callback server.
- **SSH UX hint.** After writing the SSH cert/key, the CLI prints the exact
  `ssh -i … -o CertificateFile=…` command so the user can connect immediately.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Desktop client
`bins/pathward-desktop` uses the `pathward` executable on `PATH` for device login,
logout, and profile cleanup. Build in a separate directory with
`qmake6 /path/to/bins/pathward-desktop/pathward-desktop.pro && make`.
Configure the HTTPS server and CA, then enter the cluster profile. Review an action
ID in the same browser session used for sign-in; compare the fingerprints with the
requesting client before approving. The desktop does not receive a credential from
an approval link or store a second copy of the CLI's key.

## Dependencies
The crate manifest is authoritative. `pw-authclient` owns the verified transport boundary;
`pw-join` owns enrollment types and target validation.

## Testing

## Protected SSH smoke steps

1. Log in with the native profile: `pathward login --ca <root.pem> --browser`.
2. Run `pathward ssh <user>@<ID>` to write the SSH key and certificate for that login.
3. Obtain a routed TLS certificate/key for `pathway/<ID>`. Verify the guest host key out of band and install it in OpenSSH's known-hosts file under `<ID>`; the client requires strict host verification.
4. Run `pathward pathway ssh <ID> --route-cert <routed.pem> --route-key <routed.key> --login <user>`.
5. Approve the exact shell request in the originating browser session; verify the guest prompt.
6. Repeat with `--exec 'printf smoke'` and approve only that exact command; reject a changed command.
7. Confirm a route certificate for another Pathway is rejected before any proxy connection.
Unit coverage includes durable operation reuse and mismatched-request rejection.
Auth's Pathways roundtrip and service concurrency/fault tests cover the server contract.
T23 smoke evidence includes HTTPS admin create/retry/delete and browser Ready/termination
rendering. Development mock results do not qualify real host isolation.
