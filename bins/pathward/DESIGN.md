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
| `--auth-addr <host:port>` | `127.0.0.1:3025` | Auth service address |
| `--cluster <name>` | `pathwarden` | Cluster name; selects the key directory `~/.pathward/keys/<cluster>/` |

Base URL is `http://{auth_addr}/auth/v1`. There are no environment variables
specific to this CLI (`HOME` is read to locate the key directory).

Subcommands (`Command`):

- `login [--token <t>] [--node-name <n>] [--browser]`
  - `--token` defaults to empty, `--node-name` defaults to `cli`.
  - Without `--browser`: `POST /join` with `{"token", "node_name"}`; on success
    writes `tls-cert.pem` (0644), `tls-key.pem` (0600), `tls-ca-cert.pem` (0644).
  - `--browser` (default false): browser SSO flow (see below).
- `whoami` — reads the stored `tls-cert.pem`, decodes it via `pw_ca::pem_to_der`
  + `pw_identity::parse_cert_der`, and prints `user`, `roles`, and `cluster`.
- `app --name <name>` — `POST /issue/jwt/app` with `{"app_name": name}` using the
  stored cert as bearer; prints the returned `token`.
- `ssh <USER@NODE>` — splits the positional `target` on `@`; `POST /issue/ssh`
  with `{"principals": [user]}`; writes `ssh-cert` (0644) and `ssh-key` (0600),
  then prints an `ssh -i … -o CertificateFile=… user@node` hint.
- `kube` — `POST /issue/tls` with `{}`; writes `kube-cert.pem` (0644) and
  `kube-key.pem` (0600) for Kubernetes client auth.
- `pathway` — manage ephemeral Pathways for the calling user (`PathwayAction`).
  Every action authenticates with the stored cert via `bearer()` and targets the
  Auth Service's `/auth/v1/pathways*` routes:
  - `pathway create [--backend <b>] [--image <ref>] [--vcpus <n>] [--mem-mib <n>]
    [--disk-mib <n>] [--network <mode>] [--egress <mode>] [--ttl-secs <n>]` —
    `--backend` defaults to `mock`, `--image` to `demo`, `--vcpus` to `1`,
    `--mem-mib` to `256`, `--disk-mib` to `512`, `--network` to `in_memory`
    (one of `in_memory | tap | vsock | user_mode`), `--egress` to `unrestricted`
    (`unrestricted | restricted`), `--ttl-secs` to `600`. `POST /pathways` with
    `{"spec": {backend, image: {oci: image}, vcpus, mem_mib, disk_mib, network,
    egress: {mode, allowed: []}, ttl_secs}, "roles": []}`; prints the new
    Pathway's `id`, `status`, and `backend`.
  - `pathway list` — `GET /pathways`; prints one `id  status  backend` line per
    owned Pathway (or `no pathways`).
  - `pathway get <ID>` — `GET /pathways/{id}`; pretty-prints the Pathway JSON.
  - `pathway delete <ID>` — `DELETE /pathways/{id}`; prints `deleted pathway <id>`.
  - `pathway ssh <ID>` — prints how to SSH into the Pathway: connect through the
    proxy on the `pathward-proxy-ssh` ALPN with a certificate routed to the
    `pathway/<id>` tunnel, where the in-VM agent serves the SSH session. This is
    an informational command; it makes no network request itself.

## Architecture & Implementation
`main()` runs `run().await`, printing the success message or `error: …` to
stderr, mapping to `ExitCode`.

`run()` parses the CLI, computes `base` and `keys_dir(cluster)`
(`$HOME/.pathward/keys/<cluster>`), builds a `reqwest::Client`, and dispatches:

- **login (token):** posts the join token, parses `cert_pem`/`key_pem`/
  `ca_cert_pem` from the JSON, creates the key dir, and writes the three TLS
  files with the permissions above.
- **login (browser):** `browser_login` — `POST /login_tokens` to create a login
  token, prints a `https://<proxy>/web/login?login_token=<id>` URL for the user
  to open, then polls `GET /login_tokens/{id}` every 2s for up to 5 minutes
  (150 iterations). A 404 means the token expired; a `status == "fulfilled"`
  response carries the issued cert/key/CA which are written like the token flow.
- **whoami:** reads and parses the stored cert; prints the decoded identity.
- **app / ssh / kube:** each builds an `Authorization: Bearer <base64(DER)>`
  header from the stored `tls-cert.pem` (`bearer()`), posts the relevant
  issuance request, and writes/prints the result.
- **pathway:** `pathway_command` builds the bearer header once, then dispatches
  the action. `create`/`list`/`get`/`delete` go through `pathway_request`, a
  small helper that issues an authenticated request to a `/pathways*` route and
  returns the parsed JSON body (or `Value::Null` for an empty 2xx, e.g. the
  `delete` response). `ssh` returns a static instructional string and performs no
  request.

Helpers: `field` extracts a required string from JSON; `read_cert` reads
`tls-cert.pem` (error hints to run `login` first); `bearer` builds the bearer
header; `write_file` writes content and, on Unix, `chmod`s to the given mode.

## Key Design Decisions & Rationale
- **Per-cluster key directory.** `~/.pathward/keys/<cluster>/` lets one user hold
  credentials for multiple clusters side-by-side, keyed by `--cluster`.
- **Strict key permissions.** Private keys (`tls-key.pem`, `ssh-key`,
  `kube-key.pem`) are written `0600`; public certs/CA are `0644`. The Unix-only
  `chmod` is applied after write to enforce this.
- **Cert-as-bearer for issuance.** Like `pathwardctl`, the stored client cert is
  base64-DER-encoded into a bearer header instead of mutual TLS, keeping the
  client simple while letting the Auth Service authorize each issuance.
- **Two login modes.** Token join is the simple/dev/automation path; `--browser`
  drives the production SSO/webauthn flow via a pollable login token, decoupling
  the CLI from the browser without a local callback server.
- **SSH UX hint.** After writing the SSH cert/key, the CLI prints the exact
  `ssh -i … -o CertificateFile=…` command so the user can connect immediately.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs`, `pw-ca` (`pem_to_der`), `pw-identity` (`parse_cert_der`).
External: `clap` (derive + env), `reqwest`, `tokio`, `base64`, `serde_json`.

## Testing
Smoke-tested live via `test/e2e.sh`: `pathward --auth-addr $AUTH login --token …
--node-name laptop`, then `whoami` (asserts `user: laptop`), `app --name grafana`
(asserts a JWT beginning `eyJ`), and `ssh laptop@node-1` (asserts the `ssh -i`
hint). The `--browser`, `kube`, and multi-cluster paths are exercised manually.
Underlying credential issuance is covered by the Auth Service and `pw-ca`/
`pw-identity` tests.
