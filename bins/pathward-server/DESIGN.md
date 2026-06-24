# pathward-server — Design

## Purpose
`pathward-server` is the pathwarden control-plane daemon. It runs the cluster's
Auth, Proxy, and Debug services together in a single process under a shared
supervisor. Operators run it on the central host that user CLIs, relays, and
connectors all dial into. It is the certificate authority, the join-token
validator, the RBAC decision point, and the single TLS ingress that fronts the
reverse-tunnel relay pool.

## CLI / Configuration
There is no `clap` `Cli` struct here. The only command-line argument is an
optional `--config <path>`; everything else is environment-driven (see
`load_settings`).

`--config <path>` — load a `pw_config::Root` TOML file. When present, settings
come from the file:
- `cluster_name`
- `auth.listen_addr` (default `0.0.0.0:3025`)
- `proxy.listen_addr` (default `0.0.0.0:443`)
- `proxy.public_addr` → host portion used as the proxy hostname (default `localhost`)
- `debug.listen_addr` (default `127.0.0.1:3434`)

When `--config` is absent, settings come from environment variables:

| Env var | Default | Meaning |
| --- | --- | --- |
| `PATHWARD_CLUSTER_NAME` | `pathwarden` | Cluster name baked into issued certs |
| `PATHWARD_AUTH_LISTEN_ADDR` | `0.0.0.0:3025` | Auth service HTTP listen address |
| `PATHWARD_PROXY_LISTEN_ADDR` | `0.0.0.0:443` | Proxy TLS listen address |
| `PATHWARD_PROXY_PUBLIC_ADDR` | `localhost` | Public address; host part is the proxy cert hostname/SNI and the webauthn RP ID |
| `PATHWARD_DEBUG_LISTEN_ADDR` | `127.0.0.1:3434` | Debug/health service listen address |

Additional environment variables read outside `load_settings`:

| Env var | Default | Meaning |
| --- | --- | --- |
| `PATHWARD_ENCRYPTION_KEY` | (unset → ephemeral) | CA state encryption key; if unset an ephemeral key is used and a warning is logged (state unreadable after restart) |
| `PATHWARD_BOOTSTRAP_ADMIN_DIR` | (unset) | If set, write a dev admin cert/key pair into this directory |
| `PATHWARD_JOIN_TOKEN` | `dev-token` | Plaintext join token accepted for cluster joins |
| `PATHWARD_JOIN_ROLES` | `node,app,proxy,bot` | Comma-separated roles granted to that join token |
| `RUST_LOG` | `info` | `tracing-subscriber` env filter |

## Architecture & Implementation
Startup sequence (`run()`):

1. **Settings** are loaded from `--config` or env (`load_settings`).
2. **Backend** — an in-memory `pw_backend::MemoryBackend` is created and shared
   (cloned) into every store.
3. **Encryptor** — `Encryptor::from_env()` reads `PATHWARD_ENCRYPTION_KEY`; an
   ephemeral key triggers a warning.
4. **CertAuthority** — `CertAuthority::new(cluster, enc)` wrapped in `Arc`. This
   is the TLS/SSH/JWT CA.
5. **Bootstrap admin (optional)** — if `PATHWARD_BOOTSTRAP_ADMIN_DIR` is set,
   `ca.issue_tls` mints a 24h `admin`-role cert and writes `admin-cert.pem` /
   `admin-key.pem` into that directory for `pathwardctl` to consume (dev only;
   logged as a warning).
6. **Join validator** — a `TokenValidator` holding one `AllowedToken`
   (bcrypt-hashed `PATHWARD_JOIN_TOKEN` at `BCRYPT_COST = 12`) granting
   `PATHWARD_JOIN_ROLES`.
7. **Web sessions / webauthn** — JWT signing material from the CA seeds a
   `pw_websession::Manager`; a `pw_webauthn::BackendManager` is built with the
   proxy hostname as the relying-party ID.
8. **AuthState** — assembles CA, validator, a default `RateLimiter`, a
   `BackendLockStore`, a `BackendRegistry` (inventory), the backend, a 4096-entry
   `pw_audit::BufferLog`, web sessions, webauthn, empty group→role bindings,
   cluster name, default `TtlCaps`, and a 12h `join_cert_ttl`.
9. **Proxy ingress** — the proxy's own TLS server certificate is self-provisioned
   in-process: `ca.issue_tls` mints a 12h `proxy`-role cert for the proxy
   hostname, and `Ingress::from_pem` is built from that cert/key plus the TLS CA
   chain (`ca.ca_certs(CaType::Tls)`). This makes the combined auth+proxy
   deployment self-bootstrapping with no external cert files.
10. **DebugState** — a fresh `DebugState`.
11. **Supervisor** — three services are registered:
    - `AuthSvc` → `pw_auth::serve(state, auth_listen, …)`
    - `ProxySvc` → `pw_proxy::serve(ingress, proxy_listen, auth_addr, RelayPool, …)`.
      `auth_addr` is derived from the auth listen address via `dial_addr`, which
      rewrites a wildcard host (`0.0.0.0`/`::`/empty) to `127.0.0.1` so the proxy
      can dial the in-process auth service.
    - `DebugSvc` → `pw_debug::serve(state, debug_listen, …)`
12. **Shutdown** — a `CancellationToken` is shared with all services; a
    signal-handler task cancels it on SIGINT (`ctrl_c`) or, on Unix, SIGTERM.
13. `supervisor.run(shutdown)` blocks until all services exit.

`main()` initializes `tracing-subscriber` (env filter, default `info`) and maps
`run()`'s `Result` to `ExitCode::SUCCESS`/`FAILURE`.

## Key Design Decisions & Rationale
- **Combined auth+proxy in one process.** The proxy provisions its server cert
  directly from the in-process CA rather than reading files. This removes the
  cert-distribution chicken-and-egg problem for a single-host deployment.
- **`dial_addr` wildcard rewrite.** Listening on `0.0.0.0` is correct for serving
  but not for dialing; rewriting to loopback lets the proxy reach auth without
  extra config.
- **Env-first, config-optional.** Twelve-factor-style env configuration keeps
  containerized/dev deploys simple, while `--config` supports richer TOML.
- **Dev-token + bootstrap-admin escape hatches.** A default `dev-token` and the
  `PATHWARD_BOOTSTRAP_ADMIN_DIR` admin cert make the cluster usable out of the
  box for tests/e2e; both are explicitly logged as dev-only.
- **Ephemeral encryption warning, not error.** The server still starts without
  `PATHWARD_ENCRYPTION_KEY`, but loudly warns that state won't survive restart.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]` push all failure paths through `Result`.

## Dependencies
Internal: `pw-config`, `pw-backend` (MemoryBackend), `pw-ca` (CertAuthority,
Encryptor, Issuer), `pw-join` (TokenValidator, AllowedToken, RateLimiter),
`pw-locks` (BackendLockStore), `pw-inventory` (BackendRegistry), `pw-audit`
(BufferLog), `pw-websession`, `pw-webauthn`, `pw-tunnel` (RelayPool), `pw-errs`;
services `pw-auth` (AuthState, serve), `pw-proxy` (Ingress, serve), `pw-debug`
(DebugState, serve), `pw-supervisor` (Service trait, Supervisor).
External: `tokio`, `tokio-util` (CancellationToken), `async-trait`, `tracing`,
`tracing-subscriber`.

## Testing
Smoke-tested live via `test/e2e.sh`, which boots the server with
`PATHWARD_BOOTSTRAP_ADMIN_DIR`, `PATHWARD_AUTH_LISTEN_ADDR`,
`PATHWARD_PROXY_LISTEN_ADDR`, `PATHWARD_DEBUG_LISTEN_ADDR`, and
`PATHWARD_JOIN_TOKEN`, then drives a relay join, user login/whoami/app JWT, and
admin lock/audit/CA-rotate through the running services. The composed crates
(`pw-auth`, `pw-proxy`, `pw-ca`, etc.) carry their own unit/integration tests;
this binary is the wiring layer verified end-to-end.
