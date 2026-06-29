# connector — Design

## Purpose
`connector` (crate `pw-connector-bin`, binary `connector`) is the pathwarden
machine/workload identity agent. It runs as a long-lived sidecar/daemon on a host
or in a workload, joins the cluster once with a bot identity, writes short-lived
credentials to a destination directory, and renews them on an interval. For each
configured app it also mints per-app impersonated and application certificates so
a workload can authenticate to multiple downstream apps under distinct roles.

It can additionally run in **forward mode**: for each `--forward app=host:port` it
binds a local plain-TCP listener and bridges every accepted connection through the
cluster (proxy-app) using that app's issued certificate. A service in front of the
connector is then agnostic to pathwarden — it opens a plain-TCP connection to the
connector's local port and reaches the relay-hosted resource with no TLS awareness
of its own (the connector owns the authenticated tunnel).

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
| `--forward <app=host:port>` | (none; repeatable) | Bind a local plain-TCP listener and bridge each connection through the cluster as a proxy-app client for `app`. May be repeated |
| `--proxy-sni <host>` | `localhost` | SNI presented to the proxy on the forward path (must match its server cert) |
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
6. **Forward listeners.** `spawn_forwards` brings up one local-forward listener per
   `--forward` (after the SIGINT handler installs the `CancellationToken`).
7. **Renewal loop.** Loop: sleep `--renew-secs` (or exit on cancel), `renew`, save,
   and re-issue per-app certs. Save/renew failures are logged, not fatal.

**Forward mode** (`spawn_forwards` → `run_forward_listener`): for each
`--forward app=host:port`, `parse_forward` splits on `=` and validates `app`
against `[A-Za-z0-9_-]` (it is interpolated into the credential path, so this is
a path-traversal defense — `../etc` / `a/b` are rejected). `run_forward_listener`
binds the local address and, per accepted connection, spawns a task that:
1. `read_app_creds(dest_dir, app)` reads the cluster CA (`<dest>/tls-ca-cert.pem`)
   and the app's `<dest>/<app>/tls-cert.pem` + `tls-key.pem` **per connection**, so
   credential renewals are picked up without restarting the listener (synchronous
   `std::fs` is acceptable here: small local files, off the accept loop);
2. `forward::proxy_app_client_config(ca, cert, key)` builds the rustls client config
   (verify the proxy cert against the cluster CA, present the app cert, ALPN
   `pathward-proxy-app`);
3. `forward::bridge(local, proxy_addr, proxy_sni, config)` dials the proxy, completes
   the proxy-app TLS handshake, and `copy_bidirectional`s the local stream ↔ the
   tunnel.
A bad `--forward` entry is logged and skipped so the remaining forwards still come
up; a per-connection failure is logged and the connection dropped.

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
- **Forward mode keeps the front service transport-agnostic.** The connector hosts
  the local plain-TCP listener and owns the proxy-app TLS tunnel, so the service in
  front of it needs no certificate or proxy knowledge. Credentials are reloaded per
  connection (rather than cached) so renewals are picked up live, and the forward
  `app` name is validated against `[A-Za-z0-9_-]` so it cannot escape the credential
  directory. The forward path **never** disables certificate verification.
- **0600 key files.** App private keys are chmod-restricted on Unix.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs`, `pw-authclient` (`Client`), `pw-connector`
(`CredentialStore`, `Credentials`, `StartupAction`, and the `forward` module —
`proxy_app_client_config`/`bridge`), `pw-ca` (`pem_to_der`).
External: `clap` (derive + env), `tokio`, `tokio-util` (CancellationToken),
`serde_json`, `http`, `ring` (SHA-256), `hex`, `base64`, `tracing`,
`tracing-subscriber`.

## Testing
The credential-store logic (Join vs. Renew, save/load, expiry) is covered by
`pw-connector`'s unit tests, and the proxy-app client config / ALPN by
`pw-connector::forward`'s tests. The binary's own `parse_forward` is unit-tested
(valid specs, missing `=`, empty parts, and path-traversal rejection for `../etc`
and `a/b`). The binary is otherwise smoke-tested via the e2e harness using `--once`
for a deterministic single join+save+app-issuance pass; forward mode is exercised
live by `deploy/scripts/mock-e2e.sh` (a mock initiator drives traffic through a
connector forward to a relay-hosted mock responder). The auth API paths (`/join`,
`/issue/tls`, `/issue/tls/impersonate`, `/issue/tls/app`) are validated by the Auth
Service tests.
