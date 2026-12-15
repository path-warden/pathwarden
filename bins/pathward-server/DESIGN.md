# pathward-server — Design

## Purpose
`pathward-server` is the pathwarden control-plane daemon. It runs the cluster's
Auth, Proxy, and Debug services together in a single process under a shared
supervisor. Operators run it on the central host that user CLIs, relays, and
connectors all dial into. It is the certificate authority, the join-token
validator, the RBAC decision point, and the single TLS ingress that fronts the
reverse-tunnel relay pool. It also assembles the unified browser **web layer**
served on the proxy ingress — a login/portal that is always available, plus an
optional admin console — sharing live cluster handles so what an operator sees
and edits in the browser matches what the running services enforce.

## CLI / Configuration
Arguments are parsed directly: `--config <path>`, `--dev`, `--pathways-inspect`,
`--pathways-qualify`, and `--replace-session-policy <expected-prior-fingerprint>`.
Policy replacement requires a different accepted policy; reapplying the same policy is idempotent.

`load_settings()` returns `(Settings, pw_config::Root)`. The `Settings` drive the
service listen addresses; the `Root` is the *effective* configuration the admin
console inspects and stages against (so its config view reflects the real loaded
config rather than a synthetic subset).

`--config <path>` — load a `pw_config::Root` **YAML** file (see `crates/config`).
When present, settings come from the file and the real parsed `Root` is returned
verbatim. `Root::load` also applies `PATHWARD_<SECTION>_<KEY>` env overrides on top
of the file (decoding strictly, `deny_unknown_fields`); the loader **ignores**
`PATHWARD_*` variables whose section is not a `Root` field — the secrets
(`PATHWARD_JOIN_TOKEN`, `PATHWARD_ENCRYPTION_KEY`, `PATHWARD_WEB_ADMIN_PASSWORD`)
and operational toggles (`PATHWARD_JOIN_ROLES`,
`PATHWARD_BOOTSTRAP_ADMIN_DIR`, `PATHWARD_FEDERATION_*`, …), which the binary reads
directly from the environment. This is what lets the Helm chart mount the config
file (`--config`) while still injecting secrets/toggles via env. Fields:
- `cluster_name`
- `proxy.listen_addr` (default `0.0.0.0:443`)
- `proxy.public_addr` → host portion used as the proxy hostname (default `localhost`)
- `debug.listen_addr` (default `127.0.0.1:3434`)

When `--config` is absent, settings come from environment variables, and
`env_effective_root` builds a complete effective `Root`: it synthesizes a base
YAML from the env-derived `Settings`, then applies the same `PATHWARD_*`
overrides through the real loader (`pw_config::Root::load_str_with_env`) so the
console's config view reflects *all* env-derived fields, not just the required
ones. Malformed overrides fail startup; there is no permissive synthetic fallback.
Auth has no standalone plaintext listener. `PATHWARD_AUTH_LISTEN_ADDR` and
`PATHWARD_PROXY_AUTH_ADDR` are rejected legacy overrides. Supported listener settings:

| Env var | Default | Meaning |
| --- | --- | --- |
| `PATHWARD_CLUSTER_NAME` | `pathwarden` | Cluster name baked into issued certs |
| `PATHWARD_PROXY_LISTEN_ADDR` | `0.0.0.0:443` | Proxy TLS listen address |
| `PATHWARD_PROXY_PUBLIC_ADDR` | `localhost` | Public address; host part is the proxy cert hostname/SNI and the webauthn RP ID |
| `PATHWARD_DEBUG_LISTEN_ADDR` | `127.0.0.1:3434` | Debug/health service listen address |

Additional environment variables read outside `load_settings`:

| Env var | Default | Meaning |
| --- | --- | --- |
| `PATHWARD_ENCRYPTION_KEY` | required outside explicit development mode | Stable key sealing durable CA state. Missing keys fail startup; only explicit development permits an insecure ephemeral key. |
| `PATHWARD_BOOTSTRAP_ADMIN_DIR` | (unset) | If set, write a dev admin cert/key pair into this directory |
| `PATHWARD_JOIN_TOKEN` | `dev-token` | Plaintext join token accepted for cluster joins |
| `PATHWARD_JOIN_ROLES` | `node,app,proxy,bot` | Comma-separated roles granted to that join token |
| `PATHWARD_JOIN_IMPERSONATE_ROLES` | (unset → none) | Comma-separated roles a bot joining with that token may impersonate (recorded in its `BotRecord`); required for a connector to mint app certs / forward. Logs a startup warning when non-empty (dev/test convenience) |
| `PATHWARD_PATHWAYS_ENABLED` | `false` | When `true`, `build_orchestrator` constructs the Pathways `Orchestrator` and wires it into `AuthState`; otherwise the orchestrator is `None` and the Pathways routes 404 |
| `PATHWARD_PATHWAYS_DEFAULT_BACKEND` | `mock` in development, `remote` otherwise | Default VM backend; non-development admission requires `remote` |
| `PATHWARD_PATHWAYS_READINESS_TIMEOUT_SECS` | `60` | Max seconds `create` waits for a Pathway to become `Ready` (non-positive/unparseable falls back to 60) |
| `PATHWARD_PATHWAYS_REQUIRE_TUNNEL` | `true` | `true` → readiness uses `PoolReadiness` (awaits the in-VM agent registering a real tunnel via the shared `RelayPool`); `false` → `ImmediateReadiness`, so `create` returns as soon as the backend boots (mock/e2e) |
| `PATHWARD_QUALIFICATION_PROFILE` | required outside development when Pathways is enabled | Protected candidate profile JSON |
| `PATHWARD_QUALIFICATION_RECORD` | required for production | Signed qualification record JSON |
| `PATHWARD_QUALIFICATION_SIGNATURE` | required for production | Detached ES256 artifact signature |
| `PATHWARD_QUALIFICATION_KEY` | required for production | Operator-trusted verification public key |
| `PATHWARD_PROXY_ADMIN_UI_ENABLED` | `false` | Overrides YAML `proxy.admin_ui_enabled` in the startup base. The restored authoritative snapshot, including accepted staged patches, gates the admin API; login/portal remain available when false. |
| `PATHWARD_WEB_ADMIN_USER` | (unset) | Local web admin username for bootstrap; must be set together with `PATHWARD_WEB_ADMIN_PASSWORD` |
| `PATHWARD_WEB_ADMIN_PASSWORD` | (unset) | Local web admin password for bootstrap; if either this or `PATHWARD_WEB_ADMIN_USER` is unset/empty, a generated `admin` password is created and logged once |
| `RUST_LOG` | `info` | `tracing-subscriber` env filter |

### Pathways qualification modes

With Pathways enabled, normal non-development startup loads a signed qualified profile and
requires real tunnel readiness. General adapters remain registered, but production admission
accepts only the profile's authenticated remote Firecracker runtime. No current runtime
attestation means no production create, even if every authority file is valid.

`--pathways-qualify` is an isolated evidence-collection mode, not a production bypass. It
requires the candidate profile only, forbids development mode and federation join, requires
loopback proxy/debug/SSH/Kubernetes listeners, and keeps real tunnel readiness mandatory.
It does not require a signed record of the qualification run it is intended to enable.
Actual host provisioning and signed real-host evidence remain prerequisites for production.

`--pathways-inspect` restores the actual durable `ConfigHandle`, prints the SHA-256 of the
running executable (`/proc/self/exe`), the effective configuration fingerprint, and the exact
configuration authority predicates, then exits before CA startup or listeners. Run it with
the same config, backend, and operational environment intended for qualification. The
fingerprint includes effective Pathways settings and configuration authority revisions;
evidence file paths are operational inputs, not structured `PATHWARD_PATHWAYS_*` overrides.
Changing effective settings, the executable, or a live configuration revision requires new
matching evidence. Admin and Pathways share the same restored configuration authority.

## Architecture & Implementation
Startup sequence (`run()`):

1. **Settings + effective config** are loaded from `--config` or env via
   `load_settings`, which returns `(Settings, pw_config::Root)`. The `Root` is the
   real parsed config (`--config`) or an `env_effective_root` (env), and is later
   handed to the admin console so its configuration view/handle reflects the
   actual loaded config.
2. **Backend** — production defaults to durable SQLite under `proxy.data_dir`.
   `PATHWARD_PG_URL` selects PostgreSQL, required for multiple server instances.
   Only explicit development mode selects an ephemeral in-memory backend.
3. **Encryptor** — `Encryptor::from_env_strict(dev)` requires a stable
   `PATHWARD_ENCRYPTION_KEY` outside explicit development mode.
4. **CertAuthority** — `CertAuthority::load_or_init` restores or initializes
   TLS/SSH/JWT authority from the backend with sealed keys and durable audit.
5. **Bootstrap admin (optional)** — if `PATHWARD_BOOTSTRAP_ADMIN_DIR` is set,
   `ca.issue_tls` mints a 24h `admin`-role cert and writes `admin-cert.pem` /
   `admin-key.pem`, a signed `trust.json` enrollment, and `bootstrap-ca.pem`.
   The CA bundle is for initial authenticated enrollment, not a live verifier.
   Bootstrap artifacts use private modes; this development/recovery action logs a warning.
6. **Join validator** — a `TokenValidator` holding one `AllowedToken`
   (bcrypt-hashed `PATHWARD_JOIN_TOKEN` at `BCRYPT_COST = 12`) granting
   `PATHWARD_JOIN_ROLES`, and — when `PATHWARD_JOIN_IMPERSONATE_ROLES` is non-empty —
   `with_impersonate(...)` so a joining bot's `BotRecord` permits those impersonation
   roles (a connector needs this to reach `issue/tls/impersonate → issue/tls/app`). A
   `tracing::warn!` is logged when the impersonate set is non-empty (dev/test only —
   it widens impersonation for every bot on the shared token).
7. **Web sessions / webauthn** — JWT signing material from the CA seeds a
   `pw_websession::Manager`; a `pw_webauthn::BackendManager` is built with the
   proxy hostname as the relying-party ID, the shared audit backend, and required user verification.
8. **Shared deps + Pathways orchestrator** — the `BackendLockStore` (`locks`), the audit log
   (`audit`), a `pw_tunnel::RelayPool` (`pool`), and a
   `pw_pathways_remote::HostRegistry` (`hosts`) are created once and shared across the auth handlers,
   the proxy dispatch, and the orchestrator so locks/audit/readiness/host-registration stay coherent.
   The audit log is a 4096-entry `pw_audit::BufferLog` wrapped in a `pw_audit::MetricsLog` over a
   shared `pw_metrics::Metrics`: emitting an audit event increments the matching cumulative counter
   (cert-issued / auth-failure / pathway-created) as a side effect, with no handler changes, and the
   wrapper delegates `search` to the inner buffer so the console reads the same events. A shared
   `pw_rbac::BackendRoleStore` is created (seeded with the built-in roles plus the immutable
   `pathway-user` config role); its `DynamicChecker` (`role_store.checker()`) is the cluster's
   authoritative checker, passed to **both** the orchestrator and `AuthState`, so role edits made
   through the console take effect on Pathway and auth decisions without a restart.
   `build_orchestrator` receives shared credential, role, configuration, and runtime dependencies
   and returns `None` unless `PATHWARD_PATHWAYS_ENABLED=true`. When enabled it
   registers all six VM backends into a `pw_pathways::BackendRegistry` — `mock`
   (`MockBackend`), `firecracker` (`FirecrackerBackend`), `cloud-hypervisor`
   (`CloudHypervisorBackend`), `qemu` (`QemuBackend`), `kata` (`KataBackend`), and `remote`
   (`RemoteBackend`, backed by the shared `HostRegistry`) — builds an owner-scoped `pathway-user` RBAC
   role and a default `PathwaysConfig`/`PathwayPolicy` (`max_total` 100, per-owner cap 5), selects a
   readiness probe, and assembles the `Orchestrator` with the shared `CredentialAuthority`.
   Non-development modes require `PoolReadiness`; development may use `ImmediateReadiness`.
   The restored live Pathways policy is authoritative, including its configured role limits.
   Startup logs admission requirements without claiming runtime qualification.
9. **AuthState** — assembles CA, validator, a default `RateLimiter`, the shared
   `BackendLockStore`, a `BackendRegistry` (inventory), the backend, the shared
   metrics-wrapped audit log, web sessions, webauthn, empty group→role bindings,
   cluster name, default `TtlCaps`, a 12h `join_cert_ttl`, and the `pathways`
   orchestrator handle from step 8 (`None` when disabled). Its `checker` is the
   *same* shared `DynamicChecker` the orchestrator uses, so console role edits
   affect auth decisions live; `roles` is the *same* shared `BackendRoleStore`, so a
   role created through the admin-gated `/roles` endpoints (e.g. via `pathwardctl
   role create`) is immediately visible to app-access enforcement. Auth and Pathways share one
   `CredentialAuthority` bound to the CA, backend, audit log, role/lock/trust stores, and sessions;
   derived credentials always pass its source, resource, attenuation, and durable admission checks.
10. **Proxy ingress** — the proxy's own TLS server certificate is self-provisioned
   in-process: `ca.issue_tls` mints a 12h `proxy`-role cert for the proxy
   hostname, and `Ingress::from_pem` is built from that cert/key plus the TLS CA
   chain (`ca.ca_certs(CaType::Tls)`). This makes the combined auth+proxy
   deployment self-bootstrapping with no external cert files.
11. **DebugState** — a fresh `DebugState` (mutable until the web layer is
    assembled, so the admin metrics source can be registered onto it).
12. **Local web users + bootstrap** — a `pw_webuser::WebUserStore` (over the shared
    backend, bcrypt cost 12) is created and `ensure_admin_bootstrap` makes a fresh
    cluster loginable from a browser: if `PATHWARD_WEB_ADMIN_USER` and
    `PATHWARD_WEB_ADMIN_PASSWORD` are both set, that account is seeded; otherwise an
    `admin` user is created with a generated password that is logged once (with a
    warning to change it). Already-bootstrapped clusters are left untouched.
13. **OIDC SSO connectors** — `pw_webadmin::build_connectors` resolves the config
    `sso` section (from the effective `Root`) into the runtime OIDC connectors
    (`oidc`) and their display `connectors` info. Both are shared by the login flow
    and the console's connectors view; the set is empty when no SSO is configured.
    A log line notes how many connectors loaded.
14. **Admin console (optional) + unified web layer** — when
    restored authoritative `proxy.admin_ui_enabled` is true, an `AdminState` is assembled from the
    shared handles (web sessions, the shared role store/`checker`, relay pool,
    hosts, pathways, connectors, metrics, audit, backend, locks, web users, a
    `BackendHealth`, cluster name) and the live config handle —
    `pw_config::ConfigHandle::restore(config_root, backend, audit)`, which inspects/stages
    against the effective configuration and replays pending-restart patches.
    An `AdminMetricsSource` over that `AdminState` is registered with the
    debug service so `/metrics` and the console serve the same snapshot, and
    `console_app(admin_state)` produces the console router. Then a `WebState`
    (web sessions, web users, connectors, `oidc`, a `LoginStateStore` over the
    backend with a 600s TTL, a `pw_join::RateLimiter` throttling failed local
    logins, a 12h `login_ttl`, cluster name) is built and `web_app(web_state,
    console)` produces the unified router: **login/portal is always served**, and the
    console is merged only when enabled. This router becomes the proxy's `web`
    ingress app (replacing the prior standalone `console` param).
15. **Supervisor** — already-running config, CA, lock, policy, provider, federation trust, TLS trust,
    and configured recording-retention owners are registered as soon as construction succeeds.
    A later configuration failure drains these owners without starting listeners.
    - `ProxySvc` serves verified ingress and the in-process Auth router; there is no raw Auth
      listener or header-authenticated loopback hop.
    - Enabled SSH and Kubernetes access services own their listeners, inventory heartbeats,
      connection tasks, and session runtimes. SSH also owns host-certificate renewal.
    - Enabled `PathwaysSvc` owns initial reconciliation and recurring maintenance.
    - Persistent-CA leaf maintenance owns root dialers and trust refresh.
    - `DebugSvc` exposes readiness as the conjunction of backend/authority continuity,
      required maintenance health, enabled Pathways/leaf health, and supervisor ownership state.
      Recoverable outages report unready while bounded retries remain active.
16. **Shutdown** — the supervised signal owner handles SIGINT/SIGTERM, withdraws readiness, and
    cancels the shared token. Services stop admission and join their owned work.
17. `supervisor.run(shutdown)` preserves causal child failures, including unexpected successful
    return and panic. The 30-second drain reports pending owners and returns nonzero on timeout;
    only accounted normal cancellation succeeds.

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
- **Dev-token + bootstrap-admin escape hatches.** A default `dev-token`, the
  `PATHWARD_BOOTSTRAP_ADMIN_DIR` admin cert, and `PATHWARD_JOIN_IMPERSONATE_ROLES`
  make the cluster usable out of the box for tests/e2e (the last lets a connector
  mint app certs under the shared dev token); all are explicitly logged as dev-only.
- **Ephemeral encryption warning, not error.** The server still starts without
  `PATHWARD_ENCRYPTION_KEY`, but loudly warns that state won't survive restart.
- **Pathways is opt-in and shares the server's core deps.** The orchestrator is built only when
  `PATHWARD_PATHWAYS_ENABLED=true`, and `build_orchestrator` is handed the *same* `locks`, `audit`,
  `pool`, and `hosts` instances used by the auth/proxy services — so lock revocation, audit, tunnel
  readiness, and host registration are one coherent view rather than parallel copies. All six VM
  backends register into one `BackendRegistry`, so should-tier backends drop in with no core change.
- **Readiness is configurable for mock vs. production.** `PATHWARD_PATHWAYS_REQUIRE_TUNNEL` selects
  `PoolReadiness` (the default — `create` blocks until the in-VM agent registers its reverse tunnel in
  the shared `RelayPool`) or `ImmediateReadiness` (mock/e2e, where there is no real guest agent), so
  the same binary serves both real deployments and tests without code changes.
- **One authoritative checker for auth and Pathways.** A single shared
  `BackendRoleStore`/`DynamicChecker` is wired into both `AuthState.checker` and the
  orchestrator's `rbac`, and the same store backs the admin console. Role edits
  made through the console therefore affect both auth and Pathway authorization
  live, with no restart and no risk of two divergent role tables.
- **Effective config, not a synthetic subset.** `load_settings` returns the real
  `Root` for `--config`, and `env_effective_root` rebuilds the env deployment's
  full `Root` through the actual loader. The console's config view/handle
  (`ConfigHandle::restore`) thus reflects what the cluster is really running,
  including env-derived fields, and can stage pending-restart patches over it.
- **Metrics as an audit side effect.** Wrapping the durable `BackendLog` in `MetricsLog`
  increments cumulative counters (cert-issued / auth-failure / pathway-created)
  whenever the existing handlers emit audit events — instrumentation with no
  handler changes and a single source of truth, surfaced identically via the debug
  `/metrics` endpoint and the console (`AdminMetricsSource`).
- **Login always, console opt-in.** `web_app` always serves the login/portal so a
  fresh cluster is browser-loginable (via `ensure_admin_bootstrap`), while the
  heavier admin console is merged only when the restored authoritative `proxy.admin_ui_enabled` is true.
  Both ride the existing proxy ingress as its `web` app rather than a separate
  listener.
- **App credential authorization is mandatory.** Current reviewed relay grants, required roles,
  ports, and app RBAC apply to issuance and scoped reissue. Missing catalog authority fails closed;
  deployments must provision reviewed grants rather than opt out of authorization.
- **Federation is destination-local application admission.** The leaf verifies the root
  certificate against current authenticated root trust, maps roles, and independently enforces
  local MFA, locks, reviewed target/port grants, RBAC, expiry, and durable audit. It issues a
  non-renewable leaf certificate scoped to the same application session before opening the
  target. HTTP assertions come from leaf Auth, not root Auth. SSH/Kubernetes cross-cluster
  ALPN and unscoped or further-delegable credentials are rejected.
- `PATHWARD_LEAF_MAX_USER_CONNECTIONS` sets the shared per-user concurrent federation
  admission cap (default `64`; zero is rejected). The permit is held for the live session.
  Source and destination guards retain joined cleanup ownership through local and remote
  stopped acknowledgement. Audit records link the root certificate fingerprint, root
  session, application session, leaf session/certificate, and destination relay under the
  federation operation.
- **Finite leaf refresh ownership.** The refresh owner schedules from half the earlier
  root/local trust deadline, capped at 60 seconds, rather than assuming views last a minute.
  Failed refresh withdraws readiness; stopping the refresh owner clears its readiness flag,
  and reconciliation withdraws readiness before joining root tasks. Recovery remains on the
  independently pinned, recovery-only transport; cached trust never extends live authority.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]` push all failure paths through `Result`.

## Dependencies
Internal: `pw-config` (Root, ConfigHandle, PathwaysConfig, PathwayLimitsConfig),
`pw-backend` (MemoryBackend), `pw-ca` (CertAuthority, Encryptor, Issuer),
`pw-join` (TokenValidator, AllowedToken, RateLimiter), `pw-locks`
(BackendLockStore), `pw-inventory` (BackendRegistry), `pw-audit` (BufferLog,
MetricsLog, Log), `pw-metrics` (Metrics — counters driven by audit emission),
`pw-websession`, `pw-webauthn`, `pw-tunnel` (RelayPool), `pw-errs`, `pw-rbac`
(BackendRoleStore, DynamicChecker, Checker, plus Role/Rule for the immutable
`pathway-user` role); `pw-webuser` (WebUserStore + `ensure_admin_bootstrap`);
`pw-webadmin` (WebState, AdminState, BackendHealth, AdminMetricsSource,
LoginStateStore, `build_connectors`, `web_app`, `console_app`) for the unified
browser web layer; Pathways crates (used
only when enabled) `pw-pathways` (BackendRegistry, MockBackend, FirecrackerBackend,
Capabilities), `pw-pathways-cloud-hypervisor`, `pw-pathways-qemu`,
`pw-pathways-kata`, `pw-pathways-remote` (RemoteBackend, HostRegistry),
`pw-pathways-svc` (Orchestrator, OrchestratorDeps, PathwayPolicy, PathwayStore,
AdmissionPolicy, PathwaysSvc, PoolReadiness/ImmediateReadiness/ReadinessProbe);
services `pw-auth` (AuthState, serve), `pw-proxy` (Ingress, serve), `pw-debug`
(DebugState, serve), `pw-supervisor` (Service trait, Supervisor).
External: `axum` (Router for the web ingress app), `tokio`, `tokio-util`
(CancellationToken), `async-trait`, `tracing`, `tracing-subscriber`.

## Testing
Smoke-tested live via `test/e2e.sh`, which boots the server with
`PATHWARD_BOOTSTRAP_ADMIN_DIR`,
`PATHWARD_PROXY_LISTEN_ADDR`, `PATHWARD_DEBUG_LISTEN_ADDR`, and
`PATHWARD_JOIN_TOKEN`, then drives a relay join, user login/whoami/app JWT, and
admin lock/audit/CA-rotate through the running services. The composed crates
(`pw-auth`, `pw-proxy`, `pw-ca`, etc.) carry their own unit/integration tests;
this binary is the wiring layer verified end-to-end.

## Dynamic node-join tokens (specs/resources-console)

The join `TokenValidator` is constructed with `.with_dynamic(true)`, so in addition to the static
configured `PATHWARD_JOIN_TOKEN` it also accepts admin-minted, per-relay tokens from the backend-keyed
`NodeTokenStore` (`pw-join`): single-use, TTL'd, role- and node-name-bound, looked up by `sha256(secret)`.
These are minted by the relay-provisioning core (`pw-adminops::relays`) via either the web console or
`pathwardctl relay create`. `AdminState`/`AuthState` also carry the proxy public address + SNI so the
generated relay YAML and federation leaf-config use the real coordinates.
