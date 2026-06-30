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
The connector's non-secret settings come from a **YAML config file** (`--config <path>`, the source
of truth); CLI flags override individual fields, and built-in defaults fill the rest (precedence:
**flag > file > default**). The join token is a secret and is **never** read from the file — it
always comes from `--token` / `PATHWARD_JOIN_TOKEN` (a Kubernetes Secret, not the mounted ConfigMap).

Config file schema (`config.rs`, `ConnectorConfig`, `#[serde(deny_unknown_fields)]`):

```yaml
proxy_addr:      "pathwarden.example.com:443"   # default 127.0.0.1:443
proxy_sni:       "pathwarden.example.com"       # default localhost (forward-path SNI)
bot_name:        "bot-1"                         # required
destination_dir: "/var/run/pathwarden"          # default /var/run/pathwarden
renew_secs:      1800                            # default 1800
apps:                                            # impersonate roles → issue an app cert per entry
  - name: grafana
    roles: [app]
forwards:                                        # bind 0.0.0.0:<port>, bridge through the cluster
  - app: grafana
    port: 9100
```

`Cli` (clap derive): `--config <path>`, `--token` (env `PATHWARD_JOIN_TOKEN`, required), `--once`
(single join+save then exit, for testing), and optional overrides `--proxy-addr` / `--proxy-sni` /
`--bot-name` / `--dest-dir` / `--renew-secs`, plus repeatable `--app name:role1,role2` and
`--forward app=host:port` (any given **replace** the file's `apps` / `forwards` respectively). App
and forward names are validated `[A-Za-z0-9_-]` (path-traversal defense — they index credential
directories). See [`examples/config/connector.yaml`](../../examples/config/connector.yaml).

`RUST_LOG` controls the tracing filter (default `info`).

## Architecture & Implementation
`main()` initializes tracing and runs `run().await`, mapping to an `ExitCode`.

`run()`:
0. **Resolve config.** `load_connector_config(--config)` (or an empty
   `ConnectorConfig`), then `resolve_connector(file, overrides)` applies CLI
   overrides + defaults into a `ResolvedConnector { proxy_addr, proxy_sni, bot_name,
   dest_dir, renew_secs, apps: [(name, roles)], forwards: [(app, listen_addr)] }`.
   `bot_name` is required; app/forward names are validated `[A-Za-z0-9_-]` here, so
   downstream code can trust they cannot escape `dest_dir`.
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
4. **Per-app issuance.** `issue_app_credentials` (see below) for every resolved app.
5. **Once mode.** If `--once`, return now.
6. **Forward listeners.** `spawn_forwards` brings up one local-forward listener per
   resolved forward (after the SIGINT handler installs the `CancellationToken`).
7. **Renewal loop.** Loop: sleep `renew_secs` (or exit on cancel), `renew`, save,
   and re-issue per-app certs. Save/renew failures are logged, not fatal.

**Forward mode** (`spawn_forwards` → `run_forward_listener`): the forwards were
already parsed and validated during config resolution (`config::parse_forward` /
`valid_app_name` — the app name is interpolated into the credential path, so
`../etc` / `a/b` are rejected as a path-traversal defense). `run_forward_listener`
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

**Per-app issuance** (`issue_app_credentials` → `issue_one_app`): for each resolved
`(name, roles)` app (parsed/validated during config resolution), a two-step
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
External: `clap` (derive + env), `serde` + `serde_yaml` (config file), `tokio`,
`tokio-util` (CancellationToken), `serde_json`, `http`, `ring` (SHA-256), `hex`,
`base64`, `tracing`, `tracing-subscriber`.

## Testing
`config.rs` unit tests cover the schema (parse, unknown-field rejection),
`resolve_connector` (defaults, file-forward `0.0.0.0:<port>` synthesis,
flag-overrides-file, `bot_name` required, invalid-app-name rejection), and the
`parse_forward` / `parse_app_spec` validators (including the path-traversal
rejection of `../etc` and `a/b`). The credential-store logic (Join vs. Renew,
save/load, expiry) is covered by `pw-connector`'s unit tests, and the proxy-app
client config / ALPN by `pw-connector::forward`'s tests. The binary is otherwise
smoke-tested via the e2e harness using `--once` for a deterministic single
join+save+app-issuance pass; forward mode is exercised live by
`deploy/scripts/mock-e2e.sh` (a mock initiator drives traffic through a connector
forward to a relay-hosted mock responder). The auth API paths (`/join`,
`/issue/tls`, `/issue/tls/impersonate`, `/issue/tls/app`) are validated by the Auth
Service tests.

## Re-join on renewal (specs/resources-console)

The renewal loop **re-joins** the cluster each interval (calling `/auth/v1/join` with the configured
token) rather than only renewing the certificate. Re-joining refreshes the server-side bot record's
`last_join_time`, so the admin console's Connectors (agents) page can show an accurate online/last-seen
state. If a re-join momentarily fails, the loop **falls back to a plain credential renewal**, and the
forward listeners reload credentials per connection — so forwarding is never interrupted for a bot that
still holds valid roles/permissions. Re-join cadence is `renew_secs` (default 1800s), comfortably
inside the console's 1h online window.
