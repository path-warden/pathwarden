# connector — Design

## Purpose
`connector` (crate `pw-connector-bin`, binary `connector`) is the pathwarden
machine/workload identity agent. It runs as a long-lived sidecar/daemon on a host
or in a workload, joins the cluster once with a bot identity, writes short-lived
credentials to a destination directory, and renews them on an interval. For each
configured app it also mints per-app impersonated and application certificates so
a workload can authenticate to multiple downstream apps under distinct roles.

## CLI / Configuration
Built with `clap` (derive). `Cli`:

| Flag / Env | Default | Meaning |
| --- | --- | --- |
| `--proxy-addr <host:port>` | `127.0.0.1:443` | Proxy address (single connection point) |
| `--token <t>` (env `PATHWARD_JOIN_TOKEN`) | (required) | Join token |
| `--bot-name <n>` | (required) | Bot identity to join as |
| `--dest-dir <path>` | `/var/run/pathwarden` | Directory to write credentials into |
| `--app <name:role1,role2>` | (none; repeatable) | App to serve; each gets an impersonated + app cert. May be repeated |
| `--renew-secs <n>` | `1800` | Renewal interval in seconds |
| `--once` | `false` | Run a single join+save (and one app issuance) then exit (testing) |

`RUST_LOG` controls the tracing filter (default `info`).

## Architecture & Implementation
`main()` initializes tracing and runs `run().await`, mapping to an `ExitCode`.

`run()`:
1. **Bootstrap.** `bootstrap(proxy_addr)` builds a `pw_authclient::Client`,
   fetches `GET /auth/v1/ca/certs`, and pins the first CA PEM via `set_ca`.
2. **Credential store + startup decision.** `CredentialStore::new(dest_dir)`.
   `token_hash = hex_sha256(token)`. `store.startup_action(token_hash, now)`
   returns either:
   - `StartupAction::Join` → `join(client, cli)`: `POST /auth/v1/join` with
     `{"token", "bot_name"}`, parsing `cert_pem`/`key_pem`/`ca_cert_pem`/
     `token_hash` into `Credentials`.
   - `StartupAction::Renew(existing)` → `renew(client, existing)`, falling back to
     the existing creds if renewal fails.
3. **Save** the resulting `Credentials` to the dest dir.
4. **Per-app issuance.** `issue_app_credentials` (see below) for every `--app`.
5. **Once mode.** If `--once`, return now.
6. **Renewal loop.** Install a SIGINT handler that cancels a `CancellationToken`,
   then loop: sleep `--renew-secs` (or exit on cancel), `renew`, save, and
   re-issue per-app certs. Save/renew failures are logged, not fatal.

**Renewal** (`renew`): builds an `Authorization: Bearer <base64(DER)>` from the
current cert and `POST /auth/v1/issue/tls` with `{"renew": true}`, returning new
cert/key while carrying forward the existing `ca_cert_pem` and `token_hash`.

**Per-app issuance** (`issue_app_credentials` → `issue_one_app`): for each
`--app` spec, splits `name:roles` on `:` and `roles` on `,`. Then a two-step
flow:
1. **Impersonate** — `POST /auth/v1/issue/tls/impersonate` with `{"roles": […]}`
   using the bot cert as bearer, yielding an impersonated cert.
2. **App cert** — `POST /auth/v1/issue/tls/app` with `{"app_name": name}` using
   the *impersonated* cert as bearer, yielding the app cert/key.

The result is written to `<dest_dir>/<app>/tls-cert.pem` (and `tls-key.pem`,
chmod `0600` on Unix). Per-app failures are logged and skipped (resilient
isolation) so one bad app doesn't abort the connector. App certs are re-issued
after every successful bot-cert renewal (ordering matters: the impersonation
chains off the fresh bot cert).

Helpers: `bearer_of` builds a bearer header from a PEM cert; `field` extracts a
required JSON string; `hex_sha256` hashes the token to a hex digest via `ring`.

## Key Design Decisions & Rationale
- **Join-once, renew-forever.** The credential store decides Join vs. Renew from
  the persisted token hash, so restarts reuse existing credentials and only join
  when needed — avoiding redundant joins and token replay.
- **Token never persisted in clear.** Only `hex_sha256(token)` is used to key the
  store/decide startup; the raw token stays in env/args.
- **Impersonate→app two-hop.** Per-app roles are granted via an impersonated cert
  that then issues the app cert, so each app's credential carries exactly its
  declared roles rather than the bot's full set — least privilege per app.
- **Resilient per-app isolation.** In the long-running path, a per-app issuance
  failure is logged and skipped; in `--once` mode the same code runs but the
  process exits after one pass (used by tests).
- **Re-issue after renewal.** App certs are regenerated after each bot renewal so
  downstream creds never outlive the bot identity they chain from.
- **0600 key files.** App private keys are chmod-restricted on Unix.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs`, `pw-authclient` (`Client`), `pw-connector`
(`CredentialStore`, `Credentials`, `StartupAction`), `pw-ca` (`pem_to_der`).
External: `clap` (derive + env), `tokio`, `tokio-util` (CancellationToken),
`serde_json`, `http`, `ring` (SHA-256), `hex`, `base64`, `tracing`,
`tracing-subscriber`.

## Testing
The credential-store logic (Join vs. Renew, save/load, expiry) is covered by
`pw-connector`'s unit tests. The binary itself is smoke-tested manually / via the
e2e harness using `--once` for a deterministic single join+save+app-issuance
pass. The auth API paths (`/join`, `/issue/tls`, `/issue/tls/impersonate`,
`/issue/tls/app`) are validated by the Auth Service tests.
