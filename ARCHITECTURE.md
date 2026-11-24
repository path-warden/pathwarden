# pathwarden — Architecture

> A high-concurrency reverse-SSH-tunnel and RBAC access proxy, written in Rust. 
> It issues short-lived certificates as the single source of identity, 
> multiplexes every protocol over a single TLS port, and reaches workloads that
> live behind firewalls through outbound-only reverse tunnels.

This document is the system-level synthesis. Every crate, service, and binary has its own
`DESIGN.md` with the full implementation detail; this file explains how they fit together, the trust
model, and the end-to-end flows. Follow the `→ component/DESIGN.md` links to drill in.

---

## 1. What pathwarden is

pathwarden gives users and machines **certificate-scoped, RBAC-gated, audited access** to internal
resources — TCP/HTTP applications, SSH hosts, and Kubernetes API servers — without exposing those
resources to the network. Three ideas define it:

1. **Certificates are identity.** Every actor authenticates by presenting an X.509 (or SSH)
   certificate the cluster CA minted. Roles, traits, IP pins, and routing are embedded in the
   certificate itself (custom OIDs), so no party can self-assert privileges in a request body.
2. **One port, many protocols.** Everything — the auth API, reverse tunnels, app/SSH/Kube proxying,
   and the browser UI — is multiplexed over a single TLS listener (default `:443`) and demultiplexed
   by **ALPN**. There is exactly one externally exposed port.
3. **Reach in by reaching out.** Resources never accept inbound connections from pathwarden. A
   **relay** next to the resource dials *out* to the proxy and, inside that one mTLS stream, becomes
   an SSH server the proxy opens channels toward. The proxy bridges user connections into those
   channels.

The codebase is a Cargo workspace structured as **deep library crates** (the parity-critical logic,
heavily unit-tested) wired together by **thin services and binaries**. A hard project rule forbids
`.unwrap()`/`.expect()`/`panic!` in non-test code (enforced by `scripts/check-no-panic.sh` and
per-crate `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` + `#![forbid(unsafe_code)]`).

---

## 2. Topology at a glance

```
                          ┌──────────────────────── pathward-server (control plane) ───────────────────────┐
   end users / admins     │                                                                                │
   ───────────────►  :443 │  Proxy ingress (single-port, ALPN-routed, per-conn cert policy)                │
   browsers, pathward,    │     │                                                                          │
   pathwardctl            │     ├─ ALPN pathward-auth ──────► Auth Service (CA, join, issuance, RBAC, ...)  │
                          │     ├─ ALPN h2 / http/1.1 ──────► Web UI + OIDC SSO                             │
                          │     ├─ ALPN pathward-tunnel-tls ◄─ relays/connectors register (mTLS)           │
                          │     └─ ALPN pathward-proxy-{app,ssh,kube} ─► bridged into a relay's SSH channel │
                          │                                                                                │
                          │  Debug service (:3434, localhost) — health / metrics / log-level               │
                          └──────────────────────────────────┬─────────────────────────────────────────────┘
                                                             │  reverse SSH tunnel inside one mTLS stream
                          ┌──────────────────────────────────┴─────────────────────────────────────────────┐
   firewalled network     │   relay (app) / connector (workload identity) — OUTBOUND dial only              │
   ───────────────────►   │   bridges proxy channels → local upstream (tcp:// or http://), SSH host, kube   │
                          └────────────────────────────────────────────────────────────────────────────────┘
```

The control plane is a single binary, **`pathward-server`**, that runs three services (Auth, Proxy,
Debug) under a supervisor. The data plane is **relays** and **connectors** that run next to the
protected resources. **`pathward`** (end-user CLI), **`pathwardctl`** (admin CLI) are the clients.

---

## 3. Component catalog

### Foundation crates
| Crate | Role | Design |
|---|---|---|
| `pw-errs` | Single fail-closed error taxonomy (`Error`, `Result`, `http_status()`); no blanket `From` so checks can't silently downgrade. | [→](crates/errs/DESIGN.md) |
| `pw-config` | Strict YAML loader (`deny_unknown_fields`) with `PATHWARD_<SECTION>_<KEY>` env overrides + cross-field validation. | [→](crates/config/DESIGN.md) |
| `pw-identity` | Canonical `Identity`↔X.509 encoding; custom OIDs under pathwarden's IANA PEN arc `1.3.6.1.4.1.66208.1.*`; `extract_client_cert` reads identity from the cert only, never the body. | [→](crates/identity/DESIGN.md) |
| `pw-mux` | ALPN constants + `Route` + `route_for` (fail-closed, zero-dependency) — the single-port demux key. | [→](crates/mux/DESIGN.md) |
| `pw-audit` | Bounded ring-buffer audit `Log` (`emit`/`search`) with an observable `audit.buffer_overflow` marker on drop. | [→](crates/audit/DESIGN.md) |
| `pw-adminops` | Shared admin command cores for operations exposed by both the CLI and the web console (relay provisioning, roles, locks, audit, federation) — one implementation, two thin front doors; emits its own audit so the interfaces can't drift. | [→](crates/adminops/DESIGN.md) |

### Storage
| Crate | Role | Design |
|---|---|---|
| `pw-backend` | `Backend` CRUD/CAS, atomic idempotent `conditional_batch`, and positioned `subscribe_after`; opaque revisions/cursors, exact committed `Change` records, terminal continuity loss, bounded in-memory history, and shared conformance tests. | [→](crates/backend/DESIGN.md) |
| `pw-backend-sqlite` | Embedded `sqlx` adapter; transactional state, operation receipts, and durable change log; atomic snapshot/tail and cross-handle polling. | [→](crates/backend-sqlite/DESIGN.md) |
| `pw-backend-pg` | Multi-instance `sqlx` adapter; transaction-held writer gate orders revisions and durable changes; generation-scoped `LISTEN`/`NOTIFY` wakes cursor replay without reconstructing events. | [→](crates/backend-pg/DESIGN.md) |
| `pw-backend-dynamo` | DynamoDB adapter via conditional writes + Scan ranges. **Workspace-excluded** (heavy AWS SDK; needs live DynamoDB). | [→](crates/backend-dynamo/DESIGN.md) |

### Certificates & machine identity
| Crate | Role | Design |
|---|---|---|
| `pw-ca` | The CA: TLS (rcgen ECDSA P-256), SSH (ssh-key Ed25519), JWT (ES256) issuance; private keys sealed at rest (AES-256-GCM via HKDF over `PATHWARD_ENCRYPTION_KEY`, `ring`); graceful multi-key rotation. | [→](crates/ca/DESIGN.md) |
| `pw-authclient` | Client every non-proxy component uses to reach the auth API over ALPN `pathward-auth`; TOFU CA bootstrap (`NoVerify` for the first `/ca/certs` only) then pinned mTLS via `ArcSwap`. | [→](crates/authclient/DESIGN.md) |
| `pw-connector` | Connector credential lifecycle: persist creds (0600), decide join-vs-renew (`StartupAction`) from cert expiry + `token_hash` change; plus the local-forward primitives (`forward`: proxy-app client config + per-connection bridge). | [→](crates/connector/DESIGN.md) |

### Access control & presence
| Crate | Role | Design |
|---|---|---|
| `pw-rbac` | Deny-by-default, deny-precedence role engine; trait-interpolated label selectors (`{{internal.X}}`/`{{external.X}}`). | [→](crates/rbac/DESIGN.md) |
| `pw-join` | Join-token validation (bcrypt over *all* static tokens, no early break) + an optional backend-keyed dynamic node-token store (`sha256(secret)`, single-use, TTL, name-bound — admin-minted per relay) + atomic single-use + per-IP fixed-window rate limiter. Also the **Kubernetes ServiceAccount** delegated join: a pod's projected SA JWT is verified offline against a static JWKS (algorithm pinned to the JWK key type; fail-closed subject allowlist) — no API-server call at join time. | [→](crates/join/DESIGN.md) |
| `pw-locks` | Immediate revocation; `check` is **fail-closed** (active lock→403, backend error→503, only NotFound/expired allows). | [→](crates/locks/DESIGN.md) |
| `pw-inventory` | Resource registry with TTL presence; re-register = heartbeat; dead relays age out via TTL sweep. | [→](crates/inventory/DESIGN.md) |
| `pw-session` | The pluggable `Recorder` seam (no-op + in-memory buffer implementations). | [→](crates/session/DESIGN.md) |
| `pw-recording` | Durable session recording: backend-persisted store + index for SSH byte streams and app request logs, with web-console playback. | — |

### Browser auth & provisioning
| Crate | Role | Design |
|---|---|---|
| `pw-websession` | Browser sessions: ES256 JWT **and** a server-side record (two-step validation → instant revoke); auto-renew in last 25% of TTL. | [→](crates/websession/DESIGN.md) |
| `pw-webauthn` | Assertion-only WebAuthn: port-stripped RP ID, rpIdHash/origin/challenge checks, COSE→SEC1, `ring` ECDSA verify, strict sign-count replay protection; backend credential/challenge storage. | [→](crates/webauthn/DESIGN.md) |
| `pw-sso` | OIDC authorization-code flow (discovery/JWKS/`verify_id_token`/`authorization_url`/`exchange_code`) + claims→roles `map_roles`. | [→](crates/sso/DESIGN.md) |
| `pw-scim` | SCIM 2.0 `ScimUser`/`UserGroup` model + `resolve_group_roles`/`merge_roles`. | [→](crates/scim/DESIGN.md) |

### Transport (the heart)
| Component | Role | Design |
|---|---|---|
| `pw-tunnel` | Reverse SSH tunnel over TLS. `RelayPool`, `connect_proxy` (proxy = SSH client), `serve_relay` (relay = SSH server); each channel carries a length-prefixed app-cert header verified by a `ChannelVerifier` then handed to a `ChannelBridge`. Inner SSH auth = `none`; outer mTLS is the trust boundary. | [→](crates/tunnel/DESIGN.md) |
| `pw-proxy` (service) | Single-port ALPN ingress via rustls `LazyConfigAcceptor` (per-connection `ServerConfig`); routes Auth/Tunnel/ProxyApp/ProxySsh/ProxyKube/Web; hosts the web UI + OIDC connector. | [→](services/proxy/DESIGN.md) |

### Services
| Service | Role | Design |
|---|---|---|
| `pw-auth` | The `axum` identity API: join, certificate/JWT issuance, the hardened bot-impersonation model, locks/audit/CA-rotate/role-CRUD (admin-gated), web sessions, login tokens, WebAuthn, SCIM, inventory. | [→](services/auth/DESIGN.md) |
| `pw-app` | App relay: `pick_dial_target` (multi-port), `ConnLimiter`, authenticated `AppBridge`, session inventory, and shared source-guard ownership. | [→](services/app/DESIGN.md) |
| `pw-ssh` | Possession-backed SSH admission, signed source authority, shared guards, exec and PTY ownership with joined process cleanup. | [→](services/ssh/DESIGN.md) |
| `pw-kube` | Maps identity+roles → Kubernetes `Impersonate-User`/`Impersonate-Group` headers. | [→](services/kube/DESIGN.md) |
| `pw-supervisor` | `Service` trait + lifecycle manager: concurrent start, `CancellationToken`, bounded (~30s) graceful drain, fail-fast. | [→](services/supervisor/DESIGN.md) |
| `pw-debug` | `/healthz` (all-must-pass→200/503), `/metrics`, `PUT /log-level`. | [→](services/debug/DESIGN.md) |

### Binaries
| Binary | Role | Design |
|---|---|---|
| `pathward-server` | Control plane: wires backend→CA→AuthState→Ingress→RelayPool and runs Auth+Proxy+Debug under the supervisor. | [→](bins/pathward-server/DESIGN.md) |
| `pathwardctl` | Admin CLI (lock, ca rotate, audit, pathway, federation, role) via an admin Bearer cert. | [→](bins/pathwardctl/DESIGN.md) |
| `pathward` | End-user CLI (login/whoami/app/ssh/kube), stores creds in `~/.pathward/keys/<cluster>/`. | [→](bins/pathward/DESIGN.md) |
| `relay` | Reverse-tunnel app agent: join, inventory heartbeat, run the tunnel + bridge. Reads a YAML `--config` (token via env). | [→](bins/relay/DESIGN.md) |
| `connector` | Machine/workload identity agent: join/renew, per-app impersonate→app certs, optional local-forward (plain-TCP listener bridged through the cluster). Reads a YAML `--config` (token via env). | [→](bins/connector/DESIGN.md) |
| `pathward-mock` | Transport-agnostic plain-TCP mock (echo responder / sustained initiator) for integration-testing the full service→connector→cluster→relay→service path. | [→](bins/pathward-mock/DESIGN.md) |

---

## 4. The credential model

The CA (`pw-ca`) mints three credential classes, all short-lived:

- **TLS leaf certificates** — the universal identity. Issued by `issue_tls`, signed by the TLS CA
  (ECDSA P-256). Identity is embedded as custom X.509 extensions so verifiers read it from the cert,
  not from a request body:

  Extensions live on pathwarden's IANA Private-Enterprise arc `1.3.6.1.4.1.66208.1.x` (`66208` is
  pathwarden's **registered** IANA PEN):

  | OID | Extension | Meaning |
  |---|---|---|
  | `…66208.1.1` | `OID_TRAITS` | identity traits (JSON map) |
  | `…66208.1.2` | `OID_PINNED_IP` | source-IP pin |
  | `…66208.1.3` | `OID_BOT_NAME` | bot identity (machine certs) |
  | `…66208.1.4` | `OID_RENEWABLE` | may this cert renew itself |
  | `…66208.1.5` | `OID_ROUTE_TO_APP` | target app routing (app certs) |
  | `…66208.1.6` | `OID_ROLES` | **authoritative** roles (JSON) — overrides best-effort `Subject.O` |
  | `…66208.1.7` | `OID_ROUTE_TO_CLUSTER` | target leaf-cluster routing (federation) |
  | `…66208.1.8` | `OID_BOT_INSTANCE` | per-join bot instance (theft-lock) |
  | `…66208.1.9` | `OID_GENERATION` | renewal generation counter |
  | `…66208.1.10` | `OID_MFA_VERIFIED` | **per-session MFA** — presence marks a fresh WebAuthn step-up, bound to this cert |

- **SSH certificates** — user and host certs (Ed25519 CA, `ssh-key`), carrying principals + validity;
  validated host-side by `pw-ssh::validate_user_cert`.
- **App JWTs** — ES256 tokens (`kid` = first 8 bytes of SHA-256(pubkey)) injected into HTTP upstream
  requests by the app relay (`Teleport-Jwt-Assertion`).

**Per-session MFA.** A role may set `require_mfa`. A client then performs a fresh, single-use WebAuthn
step-up and requests issuance through the MFA-gated path, which stamps `OID_MFA_VERIFIED` into the
short-lived cert; access to a `require_mfa` resource is denied without that marker. Per-role
`session_ttl` independently caps the issued cert's lifetime (minimum across the caller's roles).

**Key protection.** CA private keys are sealed with AES-256-GCM, the key derived via HKDF-SHA256 from
`PATHWARD_ENCRYPTION_KEY` (blob = `nonce‖ciphertext‖tag`); if the env var is unset the CA runs with an
ephemeral random key (and warns). **Rotation** (`rotate`) appends a new key while old keys remain
active; `ca_certs` returns all active public keys newest-first so verifiers honor a grace period.

---

## 5. Key flows

### 5.1 Single-port ALPN ingress
rustls has no Go-style `GetConfigForClient`, so the proxy uses `LazyConfigAcceptor` to peek the
ClientHello's ALPN *before* completing the handshake and select one of two pre-built configs:

- a **tunnel** ALPN (`pathward-tunnel-tls`) → `tunnel_cfg` with `WebPkiClientVerifier`
  (require-and-verify client cert — full mTLS);
- any **open** ALPN (`pathward-auth`, `pathward-proxy-*`, `h2`, `http/1.1`) → `open_cfg` with an
  optional client cert (browser-compatible).

`dispatch` then routes the accepted stream by `pw_mux::route_for(alpn)`. Unknown ALPN → dropped.

### 5.2 A relay registers (reverse tunnel established)
1. The relay dials the proxy on `:443` offering ALPN `pathward-tunnel-tls`, presenting its relay
   cert → `tunnel_cfg` mTLS verifies it.
2. The proxy parses the cert CN (`cluster/node`) and calls `pw_tunnel::connect_proxy(stream)` —
   inside the TLS stream the proxy is now an SSH **client**, the relay an SSH **server** (auth
   `none`; the mTLS already established trust).
3. The proxy stores the SSH handle in the `RelayPool` keyed by CN.
4. The relay also `PUT`s itself into inventory (`/auth/v1/resources/app/default/<app>`) and refreshes
   at half the TTL (heartbeat).

### 5.3 A user reaches an app
1. The user's client opens `:443` with ALPN `pathward-proxy-app`, presenting an **app certificate**
   (issued via the bot→impersonate→app chain, or for users via their TLS cert).
2. `open_cfg` accepts; `dispatch` → `route_relay`: the proxy picks a relay from the pool and
   `pool.open(relay_id, app_cert_der)` opens an SSH channel, writing a length-prefixed cert header.
3. On the relay, `serve_relay`'s handler reads the header, the `AppCertVerifier` re-verifies it
   against the cluster CA and extracts `RouteToApp`, then `AppBridge` connects the upstream and
   bridges: **raw `copy_bidirectional`** for `tcp://`, or **`serve_http`** (HTTP/1.1 reverse proxy +
   per-request JWT/`X-Forwarded-*` injection) for `http://`.
4. The proxy `copy_bidirectional`s the user stream ↔ the SSH channel. Bytes flow
   user → proxy → SSH channel → relay → upstream and back.

### 5.4 Joining the cluster
A node/bot/relay/connector presents a **join token** to `POST /auth/v1/join` (through the proxy via
ALPN `pathward-auth`). `pw-join` bcrypt-verifies it against every configured token (constant-time, no
early break), enforces expiry + name allowlists + **single-use** via an atomic backend `create` at
`/join_tokens/used/<hex>`, and the rate limiter caps failures per source IP. On success the CA issues
the actor's first cert (and, for bots, writes the server-authoritative `/bots/<name>` record).

The validator also runs with the **dynamic node-token** path enabled: a token not in the static list
is looked up by `sha256(secret)` in `/node_join_tokens/` — admin-minted, per-relay, single-use, TTL'd
tokens created via the admin console (Add Relay) or `pathwardctl relay create` (both call the shared
`pw-adminops::relays::provision_relay` core, which also persists a `/relay_defs/<name>` record and
renders the relay YAML, token excluded). Connectors **re-join** on each renewal interval, refreshing
`/bots/<name>` so the console's connector-agent online/last-seen state stays current.

For Kubernetes-native deploys, a **delegated (secretless) join** is also offered: a pod presents its
projected ServiceAccount JWT to the same `POST /auth/v1/join`, and `pw-join` verifies it offline
against the cluster's static JWKS — the signature algorithm is pinned to the JWK key *type* (never the
token header, defeating algorithm-confusion), and the `namespace:serviceaccount` allowlist is
fail-closed. No shared secret and no API-server call are involved.

### 5.5 Hardened machine identity (bot → impersonate → app)
Connectors get a **bot** cert (roles = `["bot"]` only). To act as a workload they:
1. `POST /issue/tls/impersonate {roles}` — requires a renewable bot cert; the requested roles must be
   a subset of the server-authoritative bot record; the result is **non-renewable** and carries **no
   bot_name** (so it can't re-impersonate).
2. `POST /issue/tls/app {app_name}` — requires a non-bot, non-renewable (impersonated) cert; embeds
   `RouteToApp`. The connector writes per-app creds under `<dest_dir>/<app>/`.

This three-hop design means a leaked app cert can't be escalated back to the bot, and a leaked bot
cert can only obtain roles the operator pre-authorized in the bot record.

**Connector local-forward.** A connector can additionally bind a local plain-TCP listener per
`--forward app=host:port` and bridge each connection into the cluster as a `pathward-proxy-app`
client, presenting the app cert it issued above. A service in front of the connector then reaches a
relay-hosted upstream with **no TLS/proxy awareness of its own** — the connector owns the
authenticated tunnel (`forward::proxy_app_client_config` always verifies the proxy cert against the
cluster CA; credentials are reloaded per connection so renewals are picked up). This is the same
proxy-app path as §5.3, just driven by the connector on behalf of an agnostic front service rather
than by a user's client.

### 5.6 Browser SSO (OIDC) and WebAuthn
The proxy's web handler serves the login/portal pages and drives the OIDC authorization-code flow:
`/web/sso/oidc/<name>/login` → 302 to the IdP (`authorization_url`); `/callback` →
`exchange_code` → `verify_id_token` (JWKS, issuer pinned) → `claims_to_traits` → `map_roles` →
issue a web session. Web sessions are ES256 JWTs **plus** a server-side record (`pw-websession`), so
revocation and locks take effect on the next request. WebAuthn (`pw-webauthn`) provides an
assertion-only second factor with strict sign-count replay protection.

### 5.7 Immediate revocation (locks)
`pathwardctl lock create --user alice` commits the restrictive lock and browser revocation
marker before awaiting audit acceptance and each covered live guard's physical-stop proof.
The shared `SessionGuard` owns source expiry, positioned authority monitoring, cancellation,
and joined cleanup. Forwarded app, SSH, and Kubernetes paths carry bounded source freshness
and explicit stopped acknowledgements. Missing proof returns an administrative error without
undoing the lock; EOF alone is not proof that remote work stopped.

---

## 6. Trust boundaries & security model

- **The certificate is the trust root.** Verifiers (proxy mTLS, `AppCertVerifier`,
  `validate_user_cert`, `extract_client_cert`) read identity/roles from CA-signed certificate
  material only. Request bodies never carry identity.
- **mTLS is the tunnel's trust boundary.** Inner SSH auth is deliberately `none`; the outer
  require-and-verify client-cert TLS is what authenticates a relay. The app cert header inside each
  channel is independently re-verified on the relay (defense in depth).
- **Fail closed, everywhere.** `Error::http_status` maps dependency failures to 503/403, never to
  success; `pw-locks::check` treats backend errors as denial; `pw_mux::route_for` drops unknown
  ALPN; RBAC is deny-by-default with deny-precedence; join tokens are single-use and rate-limited.
- **Defense against self-escalation.** Authoritative roles live in `OID_ROLES`; impersonated certs
  are non-renewable and bot-name-less; bot roles are bounded by the server record.
- **No panics, no unsafe.** The whole workspace is `forbid(unsafe_code)` and gated against
  `unwrap`/`expect`/`panic` in non-test code.

---

## 7. Cluster state (backend keyspace)

All durable state flows through the `Backend` trait. Notable keys:

| Key prefix | Owner | Contents |
|---|---|---|
| `/roles/<name>` | pw-rbac | editable RBAC roles (admin console / `pathwardctl role`); built-ins are immutable |
| `/bots/<name>` | auth | server-authoritative bot record (allowed roles + last join time) |
| `/join_tokens/used/<hex>` | pw-join | single-use marker for a consumed static join token |
| `/node_join_tokens/<hash>` | pw-join | admin-minted dynamic node-join token (single-use, TTL, role/name-bound) |
| `/relay_defs/<name>` | pw-adminops | console/CLI-created relay definition (node name, roles, apps) |
| `/locks/<target>` | pw-locks | active access lock (TTL-mirrored) |
| `/resources/<kind>/default/<name>` | pw-inventory | registered relays/apps (TTL presence) |
| `/web_sessions/<id>` | pw-websession | browser session record (TTL = JWT exp) |
| `/webauthn/credentials/<user>/<id>` | pw-webauthn | registered credentials (no TTL) |
| `/webauthn/challenges/<user>/<id>` | pw-webauthn | pending challenges (120s TTL) |
| `/webauthn/ceremonies/<operation_id>` | pw-webauthn | accepted request hash and original bounded result; atomic with counter advance and challenge consumption |
| `/usergroups/default/<name>` | pw-scim | SCIM groups (→ role bindings) |
| `/scim_users/default/<name>` | pw-scim | SCIM users |

TTL is absolute (millisecond precision) and enforced both lazily on read and by a 200 ms sweep that
emits `Delete` events. CAS uses opaque monotonic string revisions. Watchers are a broadcast channel
filtered by key prefix.

---

## 8. Testing & verification

- **Deep-module unit tests.** The security-critical logic (CA, RBAC, join, locks, webauthn, sso,
  cert validation, backend conformance) is unit-tested in its crate; ~206 in-workspace tests.
- **Conformance.** Every backend adapter runs the same `run_conformance` suite (sqlite/memory by
  default; Postgres behind `PG_TEST_URL`; DynamoDB manually behind `DYNAMO_TEST_*`).
- **Capstone integration.** `services/proxy`'s `full_relay_path_user_through_proxy_to_upstream`
  exercises the real proxy + tunnel + relay + upstream end-to-end over mTLS.
- **End-to-end.** `test/e2e.sh` boots the real `pathward-server` + `relay` and drives
  `pathward`/`pathwardctl`: single-port join, relay registration, login/whoami/app-JWT/ssh-cert,
  admin lock + audit + CA rotation.
- **Known caveat.** The russh client↔server cert-auth round-trip test in `pw-ssh` is `#[ignore]`d
  (a russh 0.49 signature-verify quirk rejects before the handler); the CA decision it would cover is
  tested directly via `validate_user_cert`.

See [`specs/pathwarden-rust-port/tasks.md`](specs/pathwarden-rust-port/tasks.md) for the
implementation tracker and the short list of remaining integration wrappers.

---

## 9. Mandated technology choices

Per the project's hard requirements, the security-sensitive primitives use vetted crates:
`ring` (sealing + ECDSA verify), `tokio` (async runtime), `russh` (SSH transport),
`rustls`/`tokio-rustls` (TLS, ring provider), `jsonwebtoken` (JWT/ES256), `reqwest` (OIDC
discovery/JWKS/token exchange), `serde` (all wire/state encoding). TLS leaf/CA generation uses
`rcgen`; SSH certs use `ssh-key`; X.509 parsing/verification uses `x509-parser`.
