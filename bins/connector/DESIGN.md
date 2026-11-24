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

`run()` resolves the file/flag/default configuration and reads the configured CA
anchor before constructing `IdentityClient`. It does not fetch unverified trust.

`CredentialStore::startup_action` permits token join only for absent credentials
or an explicit token change. Restored same-token credentials are validated and
renewed through their authenticated identity; expiry, corruption, generation
failure, or denial never falls back to token join. Missing token bindings fail
closed rather than looking like token rotation.

`CredentialSupervisor` owns bot renewal, independent application workers,
credential publication, aggregate health, forward listeners, and accepted
forward tasks. SIGINT/SIGTERM cancel the root and wait for its children. `--once`
exits after initialization. Retry exhaustion and permanent identity failures
produce a nonzero exit instead of a detached retry loop.

**Bot renewal:** the earlier configured renewal interval or certificate-derived
deadline starts renewal. After the initial attempt, exactly seven retries use
1/2/4/8/16/32/60-second delays, even for rate-limited responses. The source
certificate's expiry preempts scheduled waits, pending Auth work, and backoff.
Renewal is authenticated with the bot key and certificate, not a raw-certificate
bearer and not the join token.

**Application issuance:** bot → impersonated identity → application certificate
uses authenticated, source/target-bound durable operations. Each application
refreshes 30 seconds before its own expiry and independently retries at 2 seconds
doubling to 300 seconds. In resilient mode an affected application does not stop
other applications. At expiry its snapshot is withdrawn and readiness drops, but
an already-running refresh or scheduled retry continues while its bot remains
valid. A verified expired recovery result is retired without installation before
creating a fresh issuance operation.

**Forwarding:** required listeners are owned by the supervisor; accepted
connections capture the current immutable bot and application snapshots.
`forward::bridge(local, proxy_addr, proxy_sni, config, expires_at)` verifies proxy
TLS and bounds dial, handshake, and byte copying by the minimum captured source
expiry. The 30-second refresh lead does not deny still-valid credentials.
Source expiry closes existing connections and prevents new upstream admission.
Successful credential replacement serves new connections; it never replays
bytes from an expired connection.

## Key Design Decisions & Rationale
- **Explicit enrollment, authenticated renewal.** Restarts reuse valid same-token
  credentials. Identity failures stop rather than silently consuming the join token.
- **Token never persisted in clear.** Only `hex_sha256(token)` is used to key the
  store/decide startup; the raw token stays in env/args.
- **Impersonate→app two-hop.** Per-app roles are granted via an impersonated cert
  that then issues the app cert, so each app's credential carries exactly its
  declared roles rather than the bot's full set — least privilege per app.
- **Independent application lifecycle.** Resilient workers retry independently;
  non-resilient application failures stop the connector. Refresh timing is not a
  source-expiry extension or early invalidation rule.
- **Forward mode keeps the front service transport-agnostic.** The connector hosts
  the local plain-TCP listener and owns the proxy-app TLS tunnel, so the service in
  front of it needs no certificate or proxy knowledge. Each connection captures
  current immutable credentials and their source expiry; renewal cannot extend
  a live stream. The forward path never disables certificate verification.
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
smoke-tested through `deploy/scripts/integration.sh`: the staged setup proves
join+save+app-issuance, then the correlated generator sidecar drives one request
through a connector forward to the relay-side target recorder. The auth API paths (`/join`,
`/issue/tls`, `/issue/tls/impersonate`, `/issue/tls/app`) are validated by the Auth
Service tests.

