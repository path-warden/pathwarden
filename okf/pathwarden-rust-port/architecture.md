---
type: "README"
title: "Pathwarden — Architecture \u0026 Rationale Breakdown (Rust Port of Pathward)"
description: "Purpose. This document is the consolidated architecture and rationale reference for reimplementing the Go platform pathward (~/repo/pathward) in Rust as pathwarden. It is distilled"
resource: "pathwarden-rust-port/architecture.md"
tags:
  - "pathwarden"
  - "rust"
  - "port"
  - "architecture"
  - "rationale"
  - "breakdown"
timestamp: "2026-06-30T22:30:32Z"
---
# Pathwarden — Architecture & Rationale Breakdown (Rust Port of Pathward)

> [!summary]
> Known limitations carried over (from SECURITY.md): WebAuthn attestation not verified; SSH/Kube not browser-accessible (HTTP apps only); SCIM bearer token is long-lived (store in a secret manager);...

> **Purpose.** This document is the consolidated architecture and rationale reference for
> re-implementing the Go platform **pathward** (`~/repo/pathward`) in Rust as **pathwarden**.
> It is distilled from every specification (`pathward/specs/*`) and root document
> (`ARCHITECTURE.md`, `README.md`, `CONTEXT.md`, `SECURITY.md`, `QUICK_START.md`, `research.md`).
> It is written to be the single input from which `requirements.md`, `design.md`, and `tasks.md`
> are derived. It captures **what** the system does, **how** it is structured, and **why** each
> load-bearing decision was made — plus an explicit **Go → Rust mapping** for every subsystem.

---

## Table of Contents

1. [Overview & Goals](#1-overview--goals)
2. [Terminology & Teleport Mapping](#2-terminology--teleport-mapping)
3. [Design Philosophy (carried into Rust)](#3-design-philosophy-carried-into-rust)
4. [System Topology](#4-system-topology)
5. [Single-Port 443 Ingress (the central constraint)](#5-single-port-443-ingress-the-central-constraint)
6. [Services](#6-services)
7. [Internal Modules (deep modules)](#7-internal-modules-deep-modules)
8. [Certificate Authority & Crypto](#8-certificate-authority--crypto)
9. [Identity, RBAC & Certificate Encoding](#9-identity-rbac--certificate-encoding)
10. [Join, Tokens, Rate-Limiting & Locks](#10-join-tokens-rate-limiting--locks)
11. [Connector (machine identity) & Impersonation](#11-connector-machine-identity--impersonation)
12. [Reverse Tunnel & Relay Services](#12-reverse-tunnel--relay-services)
13. [End-User Web Authentication](#13-end-user-web-authentication)
14. [Storage Backend & Watchers](#14-storage-backend--watchers)
15. [Data Models & Backend Key Layout](#15-data-models--backend-key-layout)
16. [HTTP Auth API Surface](#16-http-auth-api-surface)
17. [Audit, Observability & Config](#17-audit-observability--config)
18. [Canonical Data Flows](#18-canonical-data-flows)
19. [Key Design Decisions & Rationale](#19-key-design-decisions--rationale)
20. [Go → Rust Implementation Mapping](#20-go--rust-implementation-mapping)
21. [Concurrency & Error-Handling Model (Rust)](#21-concurrency--error-handling-model-rust)
22. [Scope, Risks & Open Questions](#22-scope-risks--open-questions)

---

## 1. Overview & Goals

Pathward is an **infrastructure identity platform**. It issues short-lived cryptographic
credentials (SSH certs, TLS certs, JWTs) to human users and machine workloads and enforces
role-based access control (RBAC) at every protocol boundary. All cluster state lives in a
pluggable key-value backend; no component holds durable in-process state beyond a single request.

The platform is a small set of long-running **services** (auth, proxy, ssh, kube, app, debug)
managed by a **supervisor**, a set of **deep internal modules** implementing the domain logic, and
CLI tools (`pathwardctl` for admins, `pathward` for end users) plus `connector` for machine identity.

**The single hardest constraint:** *all* external traffic — relays, connectors, end users, browsers,
CLI — enters through the **Proxy on one TCP port (443)**, demultiplexed by **TLS ALPN**. The Auth
Service (port 3025) is reachable **only** by the Proxy.

### Goals for the Rust port (pathwarden)

- **Behavioral parity** with pathward's *final* state (i.e. post-`single-port-443`,
  post-`auth-security-hardening`, post-`end-user-web-auth`), not its intermediate states.
- **High concurrency** via `tokio`; one task per connection/stream/session, no shared mutable state
  between services.
- **Memory-safe crypto** via `ring`, `rustls`, `jsonwebtoken`, with **no `.unwrap()` / `.expect()`** —
  every error handled explicitly through `Result`.
- **`russh`** for the SSH protocol (node access + proxy SSH handling).
- **`reqwest` + `openidconnect`** for OIDC discovery, JWKS fetch, and code exchange.
- **`serde`** for all config, RBAC, OIDC, and wire/state structures.
- `cargo clippy` clean after every file modification.

---

## 2. Terminology & Teleport Mapping

Pathward renames Teleport concepts. The Rust port keeps **pathward** vocabulary (see `CONTEXT.md`
glossary — all package/type/function names must use these canonical terms).

| Pathward term | Teleport equivalent | Description |
|---|---|---|
| **Relay** (`relay` binary; `service/{app,ssh,kube}`) | Agent | Service-side component beside a resource. Registers via outbound reverse tunnel, relays traffic to local services. |
| **Connector** (`connector` binary; `cmd/connector`) | tbot | Machine/workload identity agent. Joins, obtains+renews short-lived TLS creds, writes them to disk, opens reverse tunnel. |
| **RelayPool** | AgentPool | Proxy-side pool of active reverse-tunnel connections. |
| **RelayID** | AgentID | `cluster/node` identifier of a connected relay. |
| **`pathward-tunnel` / `pathward-tunnel-tls` ALPN** | tunnel protocol | ALPN used by relays to register reverse tunnels. |

> **Naming note.** `connector` here means the machine-identity agent (Teleport tbot). Separately,
> an **SSO Connector** (OIDC/SAML/GitHub) is an IdP integration. Disambiguate by context; the SSO one
> is always qualified ("SSO connector"). Legacy `cmd/tbot` exists in Go as an alias — the Rust port
> uses only `connector`.

**Canonical vocabulary (must be used verbatim in code):** `identity` (not principal/subject),
`role` (not policy/permission), `node` (not server/host), `kube_cluster`, `cluster` (the pathward
cluster), `token`, `bot`, `connector` (SSO=provider/idp), `audit_event`, `lock`, `access_request`,
`inventory` (interface: `Registry`), `backend` (not store/db externally), `session`, `tunnel`,
`supervisor`, `mux`.

---

## 3. Design Philosophy (carried into Rust)

1. **Deep modules over shallow ones.** Each internal module exposes a *narrow* trait and hides all
   implementation behind it. Callers depend only on the top-level trait (`Backend`, `ca::Issuer`,
   `rbac::Checker`, `audit::Log`, `tunnel::Server`/`Client`, `inventory::Registry`), never on
   sub-modules. No circular dependencies.
2. **No shared mutable state between services.** Services communicate through the backend and the
   inventory registry — never through in-process channels or shared structs. Each service is
   independently testable and deployable.
3. **Pluggable backends everywhere.** Storage, audit log, session recording, and SSO connectors are
   trait-typed. Swapping memory → SQLite → PostgreSQL → DynamoDB requires no service-code change.
   All backend adapters must pass one shared conformance suite (`backendtest`).
4. **Fail closed.** RBAC, lock, and cert checks deny by default. A missing or unavailable dependency
   yields a 503/403, never a 200. Deny rules beat allow rules.
5. **Single connection point for non-proxy components.** Relays, connectors, SSH/kube/app services
   dial **only** `proxy_addr`. Only the Proxy holds `auth_addr`. Simplifies firewalls; removes a class
   of misconfiguration.

---

## 4. System Topology

```
┌──────────────────────────────────────────────────────────────┐
│ External: relays · connectors · CLI users · browsers          │
└───────────────┬──────────────────────────────────────────────┘
                │  TLS + ALPN, port 443 only
                ▼
┌──────────────────────────────────────────────────────────────┐
│ Proxy Service (443)                                            │
│  ALPN mux + per-connection TLS policy (GetConfigForClient):   │
│   pathward-auth        → TCP-proxy → Auth:3025                 │
│   pathward-tunnel(-tls)→ RelayPool ingress  (mTLS REQUIRED)   │
│   pathward-proxy-ssh   → SSH handler                          │
│   pathward-proxy-kube  → Kube handler                         │
│   pathward-proxy-app   → App handler (via RelayPool)          │
│   h2 / http/1.1        → Web UI (login, OIDC, WebAuthn, apps) │
└───────────────┬──────────────────────────────────────────────┘
                │ internal only
                ▼
┌──────────────────────────────────────────────────────────────┐
│ Auth Service (3025, not externally reachable)                 │
│  CA issuance · join validation · RBAC · resource CRUD ·       │
│  web sessions · WebAuthn · SSO state · audit emission         │
└───────────────┬──────────────────────────────────────────────┘
                ▼
        ┌───────────────────┐
        │ Backend           │
        │ memory/sqlite/pg/ │
        │ dynamo            │
        └───────────────────┘
```

Supervisor starts all configured services concurrently, watches SIGINT/SIGTERM, and on any service
error or signal cancels the shared context, waiting up to `ShutdownTimeout` (default 30s).

---

## 5. Single-Port 443 Ingress (the central constraint)

**Spec:** `single-port-443`. This is the most architecturally significant mechanism and the trickiest
to port to Rust.

### Problem
Previously agents needed three addresses: `proxy:443` (connectors/users), `proxy:3024` (dedicated
mTLS tunnel listener), `auth:3025` (direct auth API). Two inbound firewall rules; auth address leaked
to every component.

### Solution — ALPN-driven per-connection TLS policy
The Proxy's single 443 listener uses Go's `GetConfigForClient` — a callback that fires **after the
ClientHello is received but before the handshake completes**, when the ALPN list is already known
(`ClientHelloInfo.SupportedProtos`).

- If the client requests a **tunnel ALPN** (`pathward-tunnel` or `pathward-tunnel-tls`) → return a TLS
  config with `RequireAndVerifyClientCert` (enforced mTLS, `ClientCAs` = cluster CA pool).
- For **all other ALPNs** → return `RequestClientCert` (optional — browser-compatible).

```go
GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
    for _, proto := range hello.SupportedProtos {
        if proto == mux.ALPNTunnel || proto == mux.ALPNTunnelTLS {
            return &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool, ...}, nil
        }
    }
    return &tls.Config{ClientAuth: tls.RequestClientCert, ...}, nil   // browser-compatible
}
```

After the handshake, `internal/mux` routes the connection by negotiated ALPN to the registered handler.

### Auth API via `internal/authclient`
All non-proxy services call auth through a shared client that dials `proxy_addr` with ALPN
`pathward-auth` and sends plain HTTP over the resulting TLS connection. The Proxy's `handleAuthConn`
TCP-proxies these to the auth service. Each call opens a new connection (no pool yet).

```go
type Client struct { proxyAddr string; tlsCert tls.Certificate; caCertPEM []byte }
func New(proxyAddr string, cert tls.Certificate, caCertPEM []byte) *Client
func (c *Client) Do(ctx, method, path string, body []byte) (*http.Response, error)
func (c *Client) DoWithHeaders(ctx, method, path string, body []byte, headers map[string]string) (*http.Response, error)
func (c *Client) SetCA(caCertPEM []byte)   // upgrade after bootstrap
```

### CA bootstrap pattern (security-critical)
On first start a service has no CA PEM to verify the proxy cert. The first call (CA fetch) uses
`InsecureSkipVerify: true` **with no** `VerifyPeerCertificate` (genuinely unauthenticated — intentional,
only for the initial CA fetch). After the first successful fetch, `SetCA(caPEM)` upgrades to full
verification (`InsecureSkipVerify: true` **with** a custom `VerifyPeerCertificate` that validates
against the *cluster* CA, since Go won't call `VerifyPeerCertificate` when standard verification is on).
The app service re-creates the client entirely after join with `(relayCert, caCertPEM)`.

> **Code-review hardening (must port):** the Go review flagged two fail-open bugs to avoid:
> (a) Proxy must **error**, not silently run, when the tunnel cluster-CA pool is empty; (b) SSH/Kube
> must fetch the cluster CA first and re-init their auth client with it — never leave the proxy cert
> unverified (MITM risk).

### Result
Only port 443 is open on the Proxy. `auth_addr` removed from all non-proxy configs. The 3024 listener
and `TunnelListenAddr` field are **gone**. *(The Rust port targets this end-state; ignore intermediate
specs that still describe a dedicated 3024 listener.)*

### Rust implication (high-risk)
`tokio-rustls` does **not** expose Go's `GetConfigForClient` directly. The port must implement
per-connection ALPN-conditional client-cert policy via rustls server hooks. Options (decide in design):
- Peek the ClientHello (read TLS record, parse ALPN extension) before constructing the `ServerConfig`,
  then hand the buffered bytes to the chosen `Acceptor`; **or**
- Use `rustls::server::Acceptor` (`LazyConfigAcceptor`) which surfaces `ClientHello` (including ALPN)
  and lets you pick the `ServerConfig` for that connection — the idiomatic rustls equivalent of
  `GetConfigForClient`. Two pre-built `Arc<ServerConfig>` (one mTLS-required, one cert-optional) are
  selected per connection.

---

## 6. Services

### Auth Service (`service/auth`)
Central authority. Owns: cert issuance (SSH/TLS/JWT via `ca`), join validation (`join`), resource CRUD
(`services/local`), RBAC enforcement, lock enforcement, audit emission, SSO callbacks, web sessions,
WebAuthn. Exposes an **HTTP/JSON** API on 3025; does **not** terminate TLS itself (the Proxy forwards
`pathward-auth` connections to it). Endpoints listed in §16.

### Proxy Service (`service/proxy`)
Single ingress. Listens on 443 with the ALPN policy switch (§5); demultiplexes via `mux`; maintains the
`RelayPool`; TCP-proxies `pathward-auth`; routes SSH/kube/app; serves the browser web UI (`h2`/`http1.1`).
Self-provisions its own TLS server cert at startup by **joining the cluster** with a `join_token`
(role `proxy`), storing the cert in `data_dir`, and auto-renewing (~hourly, <1h-to-expiry check).

The Proxy also holds a **`DirectAuthClient`**: a plain HTTP client pointed straight at `auth_addr`
(not through the ALPN tunnel — *the proxy cannot tunnel through itself*). Its provisioned proxy cert
DER is base64-encoded (`ProxyCertB64`) and attached as `Authorization: Bearer` so proxy-role auth
endpoints (web sessions, WebAuthn cred IDs, SSO state) accept the call.

### SSH Service (`service/ssh`) — relay
Runs on enrolled nodes. Inits `authclient` at `proxy_addr` (no `auth_addr`); fetches SSH CA via proxy,
upgrades to CA-verified after first fetch. Listens on **3022**. Provisions an SSH **host cert** via
`POST /auth/v1/issue/ssh/host` (host key stored in datadir, mode 0600, auto-renewed). Validates user
SSH certs against the cluster CA (`ssh.CertChecker` semantics) — checks signature, expiry,
`ValidPrincipals` (requested login must be present), optional **IP pinning** (cert extension vs
`RemoteAddr`). Enforces RBAC login checks. Registers the node in `inventory` (TTL, heartbeat at TTL/2).
Records sessions (`session`), emits `session.start`/`session.end`. Opens a reverse tunnel to the proxy
(empty app-names line = node-only). Real exec/shell/pty/sftp/agent-forwarding; context cancellation
(lock/expiry) kills the subprocess.

### Kubernetes Service (`service/kube`) — relay
Proxy in front of a Kube API server. Inits `authclient` at `proxy_addr`; upgrades CA after first fetch.
Registers the kube cluster in inventory. Validates **client certs** (cert-based identity, not a header),
enforces RBAC kube checks, injects `Impersonate-User` / `Impersonate-Group` headers (groups via a
config `role → kube groups` map, unioned over the caller's roles) before forwarding to the upstream API
server. Issues kubeconfigs via `POST /kube/v1/kubeconfig` embedding a short-lived client cert
(`client-certificate-data`/`client-key-data`). Emits `kube.exec`, `kube.exec.end`, `kube.portforward`.

### Application Service (`service/app`) — relay
Runs on enrolled app hosts. Joins via `proxy_addr` with a join token; after join re-inits `authclient`
with `(relayCert, caCertPEM)` for mTLS. Registers each configured app in inventory (TTL + heartbeat).
Validates JWT or cert credentials, enforces RBAC app access **before any upstream dial**, and:
- **HTTP/HTTPS apps:** reverse-proxy to upstream URI, injecting a short-lived app JWT
  (`Teleport-Jwt-Assertion` header; cached with ~30s pre-expiry refresh), `X-Forwarded-*`, header
  rewrites and `Location` rewrites (`Rewrite{Headers,Redirect}`).
- **TCP apps** (`uri` = `tcp://…`): context-aware bidirectional pipe to upstream; multi-port via
  `tcp_ports` (`{port, end_port}` ranges); `target_port` comes from the verified app cert's
  `RouteToApp` extension; out-of-range port → `BadParameter` (not AccessDenied).
Per-session wrapper creates a `SessionTracker`, emits `app.session.start`/`.end`, monitors locks
(per-session watcher cancels the stream context on lock-in-force), and supports dynamic labels
(periodic command output, 4096-byte cap). Pre-auth per-IP connection limiter; post-auth per-username.

### Debug Service (`service/debug`)
Localhost (default `localhost:3434`): `GET /metrics` (Prometheus), `GET /healthz` (aggregated, 200 or
503+reasons), `GET /debug/pprof/*` (→ Rust: drop or replace with `tokio-console`/profiling),
`PUT /log-level` (runtime level).

### Supervisor (`service/supervisor`)
Starts registered services concurrently, waits for readiness, blocks until ctx cancel or a service
errors; on shutdown cancels ctx and waits (≤ `ShutdownTimeout`, default 30s). No service knows about
another. Trait: `Service { fn name() -> &str; async fn start(ctx) -> Result<()> }`.

---

## 7. Internal Modules (deep modules)

| Module | Responsibility | Top-level trait |
|---|---|---|
| `authclient` | Shared auth API client over ALPN `pathward-auth` (§5) | `Client` |
| `backend` | KV storage; slash-separated keys; `Revision` for CAS; `Watcher` (`EventPut`/`EventDelete`) | `Backend`, `Watcher` |
| `ca` | SSH/TLS/JWT CA; encrypted keys at rest; graceful dual-CA rotation | `Issuer` |
| `rbac` | Allow/deny rules; label selectors with trait interpolation | `Checker` |
| `audit` | Emit + search structured JSON events; ring buffer for backend outages | `Log` |
| `inventory` | Resource registry; TTL expiry; real-time watch (watcher created synchronously at construction to avoid a Register/watch race) | `Registry` |
| `join` / `join/token` | Static token validation; `Roles`, `ImpersonateRoles`, expiry, allowlists, single-use | validator |
| `config` | Strict YAML loader; `PATHWARD_<SECTION>_<KEY>` env overrides; rejects unknown fields; required-field validation | `Load(path)` |
| `errs` | Error taxonomy + HTTP/RPC status mapping | error enum |
| `mux` | ALPN/SNI demultiplexer; completes handshake, routes by negotiated ALPN | `Mux` |
| `tunnel` | Reverse-tunnel server/client + stream mux | `Server`, `Client` |
| `session` | Session recording interfaces | `Recorder` |
| `sso` / `sso/oidc` | OIDC/SAML/GitHub connectors; `claims_to_roles` mapping; JWKS verify | connector trait |
| `scim` | SCIM 2.0 user + group provisioning | handler |
| `websession` | Browser web sessions (signed JWT + backend record) | `Manager` |
| `webauthn` | WebAuthn credential storage + assertion verify (assertion-only) | `Manager` |
| `services/local` | Resource CRUD layer (users, roles, tokens) | CRUD |

---

## 8. Certificate Authority & Crypto

### CA types (three)
`ssh`, `tls`, `jwt`. CA private keys are stored **encrypted in the backend** (AES-256-GCM, key from
`PATHWARD_ENCRYPTION_KEY`; if absent an ephemeral key is generated and state becomes unreadable after
restart — must warn loudly). Rotation is **graceful**: both old and new CAs are trusted during the
grace period; `GetCACerts` returns all active keys, so verifiers accept signatures from any of them.

### Cryptographic primitives (from `SECURITY.md` — port faithfully)
| Purpose | Algorithm | Rust |
|---|---|---|
| TLS CA / client certs | ECDSA **P-256** | `ring` ECDSA + `rustls` |
| JWT signing (web sessions, app tokens) | ECDSA **P-256** (ES256) | `jsonwebtoken` ES256 |
| SSH host/user certs | **Ed25519** | `russh`/`ring` Ed25519 |
| Password hashing | **bcrypt (cost 12)** | `bcrypt` crate |
| CA private-key encryption at rest | **AES-256-GCM** | `ring::aead` |
| WebAuthn assertion verify | ECDSA P-256 / RS256 per credential | `ring` |
| Session ID / challenge generation | `crypto/rand`, 128-bit | `ring::rand::SystemRandom` |

### Certificate encoding
- **TLS:** roles in `Subject.Organization` (one O per role), traits in a custom OID extension
  (`1.3.9999.1.1` = JSON traits), cluster name in `Subject.StreetAddress`, username in CN.
  Bot certs carry a `Renewable: true` extension; optional `pinned_ip` (`1.3.9999.1.2`),
  `bot_name` (`1.3.9999.1.3`), `renewable` (`1.3.9999.1.4`). App routing is carried in a
  `RouteToApp` extension `{Name, SessionID, TargetPort, ClusterName}`.
- **SSH:** principals = username (user) / node name (host); roles/traits in cert extensions;
  Ed25519 keys; validity capped by TTL.
- **JWT:** standard claims (`sub`,`iss`,`exp`,`iat`,`aud`) + `roles`/`traits`; ES256; header `kid`
  = SHA-256 thumbprint of signing key.

### TTL caps (auth-security-hardening — enforce server-side, silently cap)
`cap_ttl(requested, max, default)`; defaults: impersonated cert **1h**, app cert **1h**, app JWT **1h**,
SSH host cert **24h**, SSH user cert **12h**, renewal cert **12h**. User certs default 12h (max ~30h);
node/bot certs ~1h auto-renewed.

---

## 9. Identity, RBAC & Certificate Encoding

**RBAC (`rbac`):** deny beats allow. Rules match resources by **kind** + **label selector**; selectors
support trait interpolation (`{{internal.logins}}`, `{{external.*}}`). Checker methods:
`CheckAccess(identity, resource, action)`, `CheckLogin(identity, node, login)`,
`CheckKubeAccess(identity, cluster, groups)`, `CheckAppAccess(identity, app)`, `FilterResources(...)`.

**Resource kinds (`ResourceKind` constants):** `node`, `app`, `kube_cluster`, `role`, `user`, `token`,
`lock`, `access_request`, and `cert_authority` (constant `CertAuthority` — **intentionally** lacks the
`ResourceKind` prefix; an acknowledged, deliberate inconsistency to preserve).

**Identity comes from the cert, never the request body.** Auth extracts the client cert from
`Authorization: Bearer <base64(DER)>`, reads CN (username) + Organization (roles) + trait extension,
and **ignores any body-supplied username/roles**. Missing cert → 401 (`auth.failure`); expired cert →
403 (`auth.failure`).

**Default built-in roles** (in `cmd/pathward-server`): `bot` allows **only** `cert_authority/read`;
`app`, `proxy`, `node` allow nothing by default. Operator roles from `auth.roles` are appended.

---

## 10. Join, Tokens, Rate-Limiting & Locks

**Join flow:** `POST /auth/v1/join` validates a token and issues an identity cert (+ cluster CA PEM,
token hash). Token record (`AllowedToken`): `Value`, `Roles`, `ImpersonateRoles`, `SingleUse`,
`ExpiresAt`, `AllowedNodeNames`, `AllowedBotNames`.

**Validation order (timing-safe):** (1) expiry check (cheap, always run); (2) **bcrypt compare always
run** (no short-circuit); (3) node-name allowlist; (4) bot-name allowlist; (5) single-use check via
backend key `/join_tokens/used/<hex(sha256(value))>`; (6) atomic `Create` to mark consumed (fails if
exists → prevents double-spend / TOCTOU); (7) mark in-memory used. On startup, scan `/join_tokens/used/*`
to restore consumed state across restarts.

**Rate limiting:** per **source IP** (from `RemoteAddr`, not headers), default 10 attempts / 60s window;
429 when exceeded; `0` disables (dev). Reset on success, increment on failure.

**Lock enforcement (`checkLock`):** checked on issue-TLS (renewal & non-renewal), issue-JWT,
issue-TLS-impersonate, issue-TLS-app, issue-SSH-host, issue-SSH-user. Lock present → 403
(`access.denied`, reason `locked`); lock store unavailable → **503** (fail closed). `CreateLock` also
calls `websession.Manager.RevokeAll(user)` synchronously so browser sessions die immediately. Lock is
checked **before** password validation (no timing oracle).

---

## 11. Connector (machine identity) & Impersonation

**Spec cluster:** `tbot-credential-lifecycle`, `tbot-rbac-impersonation`, `tbot-server-side-roles`,
`tbot-multi-app`, `tbot-impersonation-hardening`.

### Startup
1. Join: `POST /auth/v1/join` → renewable TLS cert + cluster CA PEM + token hash.
2. Re-init `authclient` with connector cert + cluster CA (mTLS).
3. Fetch permitted roles: `GET /auth/v1/bots/<name>` (cert must carry `bot`; URL name must match the
   cert's `bot_name` extension — prevents one bot reading another's record).
4. Impersonate: `POST /auth/v1/issue/tls/impersonate {roles:[...]}` (subset of permitted roles).
5. App certs: `POST /auth/v1/issue/tls/app` per configured app.
6. Write creds to destination dir; open reverse tunnel.

### Credential files (destination_dir, atomic temp→rename, mode 0600)
`tls-cert.pem`, `tls-key.pem`, `tls-ca-cert.pem`, `token-hash` (hex SHA-256, plain).

### Renewal loop
Every `renew_interval` (default 30m): `POST /auth/v1/issue/tls {renew:true}` (Bearer = current cert;
auth verifies the `Renewable` extension), then **re-issue impersonated + app certs** (ordering matters:
bot cert first, then dependent certs). Backoff base 1s/max 60s, ≤7 attempts → fatal. Role changes on the
server propagate on the next renewal (poll model — no push).

### Hardened impersonation model (two-step, server-authoritative)
- **Bot record** (`/bots/<name>`, `{name, permitted_roles, last_join_time}`) is the **sole authority**;
  cert role fields are ignored after join. `ImpersonateRoles` are stored in the bot record at join time
  (the Go impl unions them into the bot identity / `hashedToken` so they survive the one-way hash).
- Bot cert carries **only** `Organization=["bot"]` (impersonation roles *not* in the bot cert).
- `issue/tls/impersonate` guards: cert is renewable **and** contains `bot`; bot record exists;
  requested roles ⊆ `permitted_roles`. Returns a **non-renewable** cert with `Organization=[requested]`,
  no `bot_name` → cannot recurse into impersonation again.
- `issue/tls/app` guards: cert **must not** contain `bot` and **must not** be renewable (i.e. must be an
  impersonated cert). App cert carries only the impersonated roles.

This closes: forged-cert privilege escalation (server record is authority), recursive impersonation
(non-renewable + no bot_name), role bleed-through (app cert lacks `bot`), config drift (server record
wins), and renewal-perpetuated elevation (renewal re-issues only the bot cert).

### Multi-app
Top-level `destination_dir` shares the bot creds; `services: [{app_name, listen_addr, roles}]` each get
their own in-memory impersonated + app certs, refreshed independently (<30s pre-expiry). Bot creds
shared via an atomic pointer / `watch` channel. `resilient_app_sessions: true` → per-app failure
isolation with backoff (2s→5m); default = fail-fast (any app failure exits).

### SPIFFE (future / optional)
Serve the standard gRPC SPIFFE Workload API on a Unix socket: `FetchX509SVID` (stream;
`POST /auth/v1/issue/tls` with SPIFFE URI SAN), `FetchJWTSVID` (`issue/jwt/app` with audience),
`FetchX509Bundles` (cluster TLS CA bundle). Push updated SVIDs to streaming clients on renewal.
*(Out of MVP scope; flag in design.)*

---

## 12. Reverse Tunnel & Relay Services

> **Final-state design:** relays register over ALPN `pathward-tunnel-tls` on **port 443** (TLS mTLS
> enforced by the per-connection ALPN policy, §5). The older dedicated **3024** listener is removed.

> **Transport decision (Rust port): reverse *SSH tunnel over TLS*.** The reverse tunnel is an **SSH
> transport (`russh`) carried inside the relay's outbound TLS connection** to the Proxy — *not* a custom
> binary mux and *not* `yamux`. The relay opens one TLS connection (ALPN `pathward-tunnel-tls`, mTLS via
> the rustls layer), and over that encrypted byte stream both peers run an SSH transport. **SSH channels
> are the stream-multiplexing primitive**: each user/connector request to a relay resource becomes one
> SSH channel inside the tunnel. Thus `russh` powers *both* the SSH access service (§6) and the reverse
> tunnel mux. Rationale: SSH gives mature, well-specified connection multiplexing, flow control, and
> keepalive for free; layering it over TLS keeps the single-port-443 ALPN ingress and mTLS peer
> authentication intact (TLS authenticates the relay's cluster identity; the inner SSH layer provides the
> channel mux and per-channel lifecycle). Trade-off vs a raw mux: a second handshake (TLS then SSH) per
> tunnel and an extra protocol layer, accepted for the robustness and the "reverse SSH tunnel" model.

### Tunnel establishment (relay → proxy)
1. Relay dials `proxy_addr` over TCP, completes the TLS handshake with ALPN `pathward-tunnel-tls`,
   presenting its relay client cert; the Proxy enforces `RequireAndVerifyClientCert` for this ALPN and
   pins the relay identity (CN = node, cluster from cert) from the verified TLS peer cert.
2. Over the established TLS byte stream, the two peers run an **SSH transport** (`russh`): the relay acts
   as the SSH **client**, the Proxy as the SSH **server** (or the symmetric arrangement chosen in
   design — the relay is the connection initiator). SSH host/user auth inside the tunnel is bound to the
   already-verified TLS identity (the TLS mTLS handshake is the authenticating layer; the inner SSH auth
   may be a no-op/`none` or a cert echo, decided in design — the security boundary is the TLS cert).
3. The relay advertises its served resources (node and/or app names) via an initial SSH **global
   request** (or a dedicated control channel), and the Proxy registers the tunnel in the **RelayPool**
   keyed by `RelayID` (`cluster/node`).

### Stream multiplexing via SSH channels
When a user/connector connects to the Proxy for a relay resource (e.g. ALPN `pathward-proxy-app` or
`pathward-proxy-ssh`), the Proxy **opens a new SSH channel** to the relay over that relay's tunnel. The
caller's app/route identity is carried as the **channel-open request payload**: the length-prefixed DER
of the caller's app cert (≤4096 bytes; `RouteToApp` extension identifies app/session/port). The relay
**re-verifies** that cert against the cluster CA before dialing the upstream (defense-in-depth: Proxy
verifies first, relay verifies again), then bridges the SSH channel ↔ upstream socket. No anonymous
fallback — a channel with a missing or invalid cert is rejected (`access.denied`). Each channel is an
independent `tokio` task; SSH flow control prevents head-of-line blocking across channels.

> **`russh` mapping.** Tunnel server/client = `russh::server`/`russh::client` running over the
> `tokio-rustls` `TlsStream` (rather than a raw TCP socket). A new request = `channel_open_session`
> (or a custom direct-tcpip-style open) carrying the route payload. The SSH access service (node SSH on
> 3022 and the proxy `pathward-proxy-ssh` handler) is a *separate* `russh` server handling real
> exec/shell/pty/sftp — do not conflate it with the tunnel's SSH transport, though both use `russh`.

### Reconnect & presence
Relay reconnect loop: exponential backoff base 1s / max 60s / ±10% jitter, indefinite; emits
`tunnel.reconnect`/`tunnel.connected`. Inventory presence via `PUT /auth/v1/resources/<type>/default/<name>`
with TTL (default 10m), heartbeat at TTL/2 (5m); disconnect → graceful TTL expiry (no hard delete).
Startup orphan cleanup deregisters stale records from a prior instance. Real-time updates via the
inventory watcher (reconnect on watcher failure).

---

## 13. End-User Web Authentication

**Spec:** `end-user-web-auth`, `web-auth-test-scaffold`.

### Web sessions (`websession::Manager`)
Sessions are **signed JWTs (ES256, cluster JWT CA)** backed by a server-side backend record. Revoking
deletes the record → token invalid immediately regardless of `exp`.

```
Issue(username, roles, traits, ttl, connector_id) -> (token, Session)
Validate(token) -> ValidateResult            // auto-renews within last 25% of TTL
Renew(session_id) -> (token, Session)
Revoke(session_id); RevokeAll(username); GetByID(session_id)
```

JWT claims: `sub`=username, `jti`=session_id, `iss`=cluster, `aud="web"`, `iat`, `exp`, `roles`,
`traits`. Backend `/web_sessions/<id>` (JSON, TTL = `ExpiresAt`). Cookie **`pathward_session`**:
`HttpOnly; Secure; SameSite=Lax; Domain=.<cluster-root-domain>; Path=/` (Lax — *not* Strict — so the
cookie survives the cross-site IdP redirect-back).

**Two-step validation (`requireWebSession`):** verify JWT signature locally (cheap pre-filter, rejects
tampered/expired), then re-check the backend record via `GET /auth/v1/web_sessions/<id>` through
`DirectAuthClient` (authoritative — catches logout/lock before `exp`).

### WebAuthn (`webauthn::Manager`) — assertion only
Credentials are registered by **admins** via `pathwardctl` (no in-browser attestation). Verify each
assertion: (1) `rpIdHash` = SHA-256 of the **bare hostname** (port stripped from `public_addr` — else
hash mismatch); (2) `origin` = `https://<hostname>`; (3) challenge matches stored (2-min TTL); (4)
signature via the credential's COSE key; (5) **sign-count strictly increases** (replay/clone defense);
(6) delete challenge on success. Keys: `/webauthn/credentials/<user>/<cred_id>` (no TTL),
`/webauthn/challenges/<id>` (2-min TTL). A `credential_ids` endpoint (proxy role) returns IDs+names
only (no public keys) to populate `allowCredentials`; the full credentials endpoint requires **admin**.

### OIDC browser flow (`sso/oidc`)
State is server-side & single-use: `POST /auth/v1/sso/state` → `state_id` (used as the OAuth2 `state`);
callback consumes it via `GET /auth/v1/sso/state/<id>` (delete → replay-proof; carries optional
`login_token` for CLI). ID token verified via JWKS (discovery at `<issuer>/.well-known/openid-configuration`,
JWKS cached ~5m, background refresh; authorization-code flow only — no implicit). `claims_to_roles` rules
evaluated in order, matched roles unioned; `value:"*"` matches any non-empty; no match → fall back to raw
`groups` as role names. **All** string ID-token claims populate `Identity.Traits` (so non-group claims
like `department` are matchable). No roles after mapping → 403 (`access.denied`).

### CLI browser login (login tokens)
`pathward login --proxy <addr> --browser`: `POST /auth/v1/login_tokens` → `token_id` (5-min TTL); open
`/web/login?login_token=<id>`; user logs in (local/OIDC + optional WebAuthn); proxy fulfills via
`POST /auth/v1/login_tokens/<id>/fulfill` (cert/key/CA); CLI polls `GET /auth/v1/login_tokens/<id>`
every 2s until `fulfilled`; **token deleted on first fulfilled read** (minimize private-key exposure;
5-min TTL is only a backstop). CLI writes to `~/.pathward/keys/<cluster>/`. Open-redirect guard:
post-login redirect must be a relative path.

### Proxy web routes (`service/proxy/web_handlers.go`)
`GET/POST /web/login`, `GET /web/sso/oidc/<name>/login`, `GET /web/sso/oidc/<name>/callback`,
`GET /web/webauthn/challenge`, `POST /web/webauthn/assert`, `GET /web/` (RBAC-filtered portal),
`GET /web/logout`, and `<app>.<cluster-domain>/` (validate session + `CheckAppAccess` + proxy to relay).
Login/portal HTML are embedded constants (self-contained binary). Requires wildcard DNS
`*.cluster.example.com → proxy-ip`.

---

## 14. Storage Backend & Watchers

**`Backend` trait:** `Create`, `Put`, `Get`, `Delete`, `DeleteRange`, `GetRange(limit)`,
`CompareAndSwap`, `NewWatcher(Watch) -> Watcher`, `Close`. Keys are slash-separated paths; items carry an
opaque `Revision` for optimistic concurrency. `Create` is atomic (used for single-use token consumption).
TTL support is required (expiring keys).

**Adapters:** `memory` (tests), `sqlite` (dev/single-node), `pg` (primary — ACID + `LISTEN/NOTIFY`
watcher), `dynamo` (AWS — Streams watcher, `NEW_AND_OLD_IMAGES`; falls back to in-memory fanout if
streams disabled, with a warning). All adapters must pass the shared `backendtest` conformance suite.

**Watcher semantics:** delivers `EventPut`/`EventDelete` for key prefixes. `inventory::Store`
establishes its watcher **synchronously at construction** to eliminate a Register/watch race.

**Rust mapping:** `Backend` is an `#[async_trait]`. `pg` → `sqlx` (Postgres `LISTEN/NOTIFY` → broadcast
fanout); `sqlite` → `sqlx`/`rusqlite`; `dynamo` → `aws-sdk-dynamodb` + `dynamodbstreams`; `memory` →
`tokio::sync` + `BTreeMap`. TTL via a sweep task or backend-native expiry.

---

## 15. Data Models & Backend Key Layout

| Key pattern | Content | TTL |
|---|---|---|
| `/users/default/<name>` | user (bcrypt pw hash, traits) | none |
| `/roles/default/<name>` | role (allow/deny rules) | none |
| `/nodes/default/<name>` · `/resources/<type>/default/<name>` | inventory resource (labels, addr, app_spec) | ~10m (heartbeat) |
| `/tokens/default/<name>` | join token record | none |
| `/join_tokens/used/<hex(sha256(value))>` | `{consumed_at}` (single-use marker) | none |
| `/bots/<name>` | `{name, permitted_roles, last_join_time}` | none |
| `/web_sessions/<session_id>` | `Session` JSON | `ExpiresAt` |
| `/sso/state/<state_token>` | `{connector_id, login_token}` | 5m |
| `/webauthn/credentials/<user>/<cred_id>` | `Credential` (COSE pubkey, sign_count, name, aaguid) | none |
| `/webauthn/challenges/<id>` | `Challenge` | 2m |
| `/login_tokens/<token_id>` | `LoginToken` (status, cert/key/ca PEM) | 5m |
| `/sessions/app/<session_id>` | `SessionTracker` | session-bound |
| `/usergroups/default/<name>` | SCIM group (members, external_id) | none |
| CA keys (encrypted) | per CA type | none |

All structures are `serde`-(de)serializable. Wire bodies are JSON; cert material is PEM
(base64-DER for the Bearer header).

---

## 16. HTTP Auth API Surface

Issuance & identity: `POST /auth/v1/join`; `POST /auth/v1/issue/tls` (renew flag);
`POST /auth/v1/issue/tls/impersonate`; `POST /auth/v1/issue/tls/app`; `POST /auth/v1/issue/ssh`;
`POST /auth/v1/issue/ssh/host`; `POST /auth/v1/issue/jwt/app`; `GET /auth/v1/ca/certs?type=`;
`POST /auth/v1/ca/rotate`; `GET /auth/v1/bots/<name>` (+ `PUT`/`DELETE` admin).
Resources/inventory: `PUT|GET|DELETE /auth/v1/resources/<kind>/<ns>/<name>`; `*/sessions/ssh`;
`GET /auth/v1/sessions/app`.
Web auth: `POST|GET|DELETE /auth/v1/web_sessions[/<id>]` (+ `?username=`);
`POST /auth/v1/login_tokens`, `GET /auth/v1/login_tokens/<id>` (none-auth, delete-on-fulfilled-read),
`POST /auth/v1/login_tokens/<id>/fulfill`; `POST /auth/v1/sso/state`, `GET /auth/v1/sso/state/<id>`;
WebAuthn: `POST /auth/v1/webauthn/credentials` (admin), `GET /auth/v1/webauthn/credentials/<user>`
(admin), `DELETE …/<user>/<id>` (admin), `GET …/credential_ids/<user>` (proxy),
`GET …/has_credentials/<user>` (proxy), `POST …/challenges`, `POST …/verify`.
Kube: `POST /kube/v1/kubeconfig`. SCIM: `/scim/v2/Users`, `/scim/v2/Groups` (CRUD).

Auth required per endpoint is enforced by cert role (`proxy`, `admin`, `bot`, or none) as annotated in
ARCHITECTURE.md §"Auth Service additions".

---

## 17. Audit, Observability & Config

**Audit (`audit::Log`):** structured JSON events; ring buffer absorbs backend outages and emits
`audit.buffer_overflow` on drop. Event types: `session.start/end`, `app.session.start/end`,
`cert.issued`, `access.denied`, `auth.failure`, `bot.join.failure`, `ca.rotation`,
`lock.created/deleted`, `access_request.created/reviewed`, `tunnel.reconnect`, `kube.exec[.end]`,
`kube.portforward`, `usergroup.updated/deleted`.

**Logging:** `log/slog` → Rust `tracing` + `tracing-subscriber`; runtime level via `PUT /log-level`.
**Metrics:** Prometheus at `:3434/metrics` → `metrics`/`prometheus` crate. **Health:** `/healthz`.

**Config (`config`):** strict YAML (reject unknown fields → `#[serde(deny_unknown_fields)]`),
`PATHWARD_<SECTION>_<KEY>` env overrides, required-field validation. Non-proxy service configs
(`AppConfig`, `SSHConfig`, `KubeConfig`) have `proxy_addr` and **no** `auth_addr`; only `ProxyConfig`
keeps `auth_addr`. Full example in `pathward/README.md` / `ARCHITECTURE.md` §Configuration (cluster_name,
auth.backend/tokens/roles/audit_log/cert_ttl, proxy.listen/public/auth_addr/join_token/data_dir,
top-level `sso.oidc[]`, ssh/kube/app/connector/debug sections).

---

## 18. Canonical Data Flows

**Browser OIDC login:** `/web/login` → `/web/sso/oidc/<n>/login` (POST sso/state → redirect to IdP) →
callback (consume state, exchange code, verify ID token via JWKS, apply claims_to_roles, optional
WebAuthn verify, `POST web_sessions`, set cookie, redirect `/web/`).

**App subdomain:** `GET https://app.cluster/` (cookie) → JWT verify → backend re-check via
`DirectAuthClient` → `CheckAppAccess` → `RelayPool.DialApp(app)` → stream response.

**CLI browser login:** `POST login_tokens` → open browser → user logs in → proxy fulfills → CLI polls
2s → writes creds.

**App access (CLI):** `pathward app login` (ALPN `pathward-auth` → JWT, RBAC) → local proxy :8888 →
`pathward-proxy-app` (proxy validates JWT+RBAC) → RelayPool → app relay → upstream.

**SSH:** `pathward ssh alice@node` (`pathward-auth` → SSH cert, RBAC) → `pathward-proxy-ssh` (validate
+ RBAC login) → RelayPool → SSH service handles + records.

**Connector:** join → bots/<name> → impersonate → app certs → write → reverse tunnel; renewal every 30m.

---

## 19. Key Design Decisions & Rationale

- **`GetConfigForClient` vs separate listener.** Fires after ClientHello so ALPN is known pre-handshake →
  per-connection TLS policy on one port; a second listener forced two addresses + two firewall rules.
- **Shared `authclient` vs per-service HTTP.** The dial-with-ALPN + plain-HTTP pattern is identical in
  four services; one module avoids duplication and centralizes future pooling/retry.
- **`auth_addr` removed (not optional).** Two code paths would both need maintaining/testing; one
  consistent route only.
- **`InsecureSkipVerify` + custom `VerifyPeerCertificate`.** Go won't call the custom verifier when
  standard verification is on; to verify against the *cluster* CA (not system roots) you must skip
  standard verification and verify manually. Nil CA at bootstrap = intentionally unauthenticated first
  CA fetch.
- **Proxy uses `DirectAuthClient`, not `authclient`.** The proxy can't tunnel through itself; its own
  auth calls go straight to `auth_addr` with a Bearer proxy-cert.
- **Two-step web-session validation.** JWT alone can't see server-side revocation; the backend lookup is
  authoritative, the JWT is a cheap pre-filter.
- **WebAuthn RPID from hostname, not `public_addr`.** Port in RPID → SHA-256 mismatch vs the browser's
  hostname hash → every assertion fails.
- **Login token deleted on first fulfilled read.** Minimizes private-key exposure window; TTL is only a
  backstop for a never-polling CLI.
- **`credential_ids` separate from `credentials`.** Proxy holds a proxy cert, not admin; it needs only
  IDs/names for `allowCredentials`, never public keys.
- **OIDC state stored in auth backend, `state_id` reused as OAuth2 state.** Survives proxy restarts /
  multi-proxy; the IdP returns the exact lookup key — no secondary mapping; single-use → replay-proof.
- **`bot` role allows only `cert_authority/read`.** Least privilege; app access flows through
  per-token impersonation roles, not a blanket `app/read`.
- **`ImpersonateRoles` server-side authority (bot record), encoded at join.** Auth verifies subset
  without a per-request lookup; cert tampering can't exceed `permitted_roles`.
- **`CertAuthority` keeps no `ResourceKind` prefix.** Deliberate, acknowledged inconsistency — preserve.
- **TTL silently capped (200, not error).** Clients may always request more; server enforces the max
  transparently without breaking callers.
- **Single-use token persisted + atomic `Create`.** Survives restart; atomic write prevents
  double-spend race.
- **Reverse SSH tunnel over TLS (Rust port).** The tunnel is an SSH transport (`russh`) inside the
  relay's mTLS TLS connection; SSH channels multiplex per-request streams. TLS mTLS authenticates the
  relay's cluster identity; SSH supplies mature multiplexing, flow control, and keepalive. Chosen over a
  hand-rolled binary mux / `yamux` for robustness and to realize the "reverse SSH tunnel" model.
- **Reverse-tunnel app identity via in-band channel-open DER (not TLS re-wrap).** The caller's app cert
  DER rides the SSH channel-open request, travels inside the TLS+SSH tunnel (MITM-proof), and is
  re-verified at the relay. (TLS re-wrap is the stronger but more complex future option.)
- **Connector hard-fails on app-cert issuance.** No silent fall-back to unauthenticated routing
  (fail-closed).
- **`SameSite=Lax`.** Strict would drop the cookie on the cross-site IdP redirect-back.

---

## 20. Go → Rust Implementation Mapping

| Concern | Go (pathward) | Rust (pathwarden) |
|---|---|---|
| Async runtime | goroutines + `context.Context` | **`tokio`** + `tokio_util::sync::CancellationToken` |
| TLS / base proxy | `crypto/tls` | **`rustls`** + `tokio-rustls` |
| Per-conn ALPN TLS policy | `GetConfigForClient` | `rustls` **`LazyConfigAcceptor`** (inspect `ClientHello` ALPN → pick `Arc<ServerConfig>`) |
| SSH protocol (access service) | `golang.org/x/crypto/ssh` | **`russh`** (node SSH server on 3022 + proxy `pathward-proxy-ssh` handler), `russh-keys` |
| Reverse tunnel transport | TLS + custom binary mux | **reverse SSH tunnel over TLS**: `russh` transport carried inside a `tokio-rustls` `TlsStream`; SSH channels = stream mux |
| Certified crypto | stdlib + `x/crypto` | **`ring`** (ECDSA P-256, Ed25519, AES-256-GCM, SHA-256, rand) |
| JWT | `golang-jwt/jwt/v5` | **`jsonwebtoken`** (ES256) |
| OIDC discovery / JWKS | custom + `x/oauth2` | **`openidconnect`** + **`reqwest`** |
| HTTP server (auth API, web UI) | `net/http` | `axum` or `hyper` (auth API is plain HTTP behind the proxy tunnel) |
| HTTP client (authclient, OIDC) | `net/http` | **`reqwest`** (rustls backend) / raw `tokio-rustls` for ALPN dials |
| Config | custom strict YAML loader | **`serde`** + `serde_yaml`, `#[serde(deny_unknown_fields)]` |
| RBAC / OIDC / state structs | structs + `encoding/json` | **`serde`** derives |
| X.509 build/parse + custom OIDs | `crypto/x509` | `rcgen` (issue) + `x509-parser`/`x509-cert` (parse extensions/OIDs) |
| bcrypt | `x/crypto/bcrypt` | `bcrypt` (cost 12) |
| Postgres backend + LISTEN/NOTIFY | `pgx` | `sqlx` (Postgres) + broadcast fanout |
| SQLite backend | `mattn/go-sqlite3` | `sqlx`/`rusqlite` |
| DynamoDB + Streams | aws-sdk-go-v2 | `aws-sdk-dynamodb` + `aws-sdk-dynamodbstreams` |
| Logging | `log/slog` | **`tracing`** + `tracing-subscriber` |
| Metrics | Prometheus | `metrics` + `metrics-exporter-prometheus` |
| Errors / RPC mapping | `internal/errs` | `thiserror` (typed) + status mapping; **no `unwrap`/`expect`** |
| PTY (SSH exec/shell) | `creack/pty` | `pty-process` / `nix` openpty |
| WebAuthn COSE verify | custom | `ring` + `ciborium` (COSE decode), `webauthn-rs` *(evaluate; may need custom to match assertion-only/admin-registered model)* |
| pprof / debug | `net/http/pprof` | `tokio-console` / drop |

---

## 21. Concurrency & Error-Handling Model (Rust)

**Concurrency.** One `tokio` task per accepted connection; within a reverse tunnel, one task per mux
stream; SSH sessions spawn per-channel sub-tasks. Bidirectional pipes use `tokio::select!` so they exit
on *either* copy completing *or* `CancellationToken` firing (locks, session termination, shutdown).
Shared per-process state (rate-limiter maps, RelayPool, active sessions) lives behind `Arc<Mutex<…>>` /
`Arc<RwLock<…>>` / `dashmap`; cross-task signals use `tokio::sync::{watch, broadcast, mpsc}`.
Connector shares rotating bot creds via `tokio::sync::watch`. Heartbeats and JWKS refresh use
`tokio::time::interval`; backoff via an explicit exponential helper (base/max/jitter). Concurrency cap
≈ `min(16, cores-2)` is **not** a product constraint — design for thousands of concurrent
tunnels/sessions.

**Error handling (mandatory).**
- **No `.unwrap()` / `.expect()` anywhere.** Every fallible operation returns `Result<_, Error>`;
  propagate with `?`. Lints: deny `clippy::unwrap_used`, `clippy::expect_used`,
  `clippy::panic` at the crate root.
- A typed error enum per module (`thiserror`) plus a top-level `errs` taxonomy mapping to HTTP/RPC
  status (mirroring Go `internal/errs`): `NotFound`→404, `AccessDenied`→403, `BadParameter`→400,
  `AlreadyExists`→409, `Unavailable`→503, `Unauthenticated`→401.
- **Fail closed:** dependency errors map to 503/403, never a permissive default. Lock-store
  unavailability → 503.
- `cargo clippy` (warnings-as-errors recommended) after **every** file modification, per the build
  contract.

---

## 22. Scope, Risks & Open Questions

**High-risk / decide in design:**
1. **Per-connection ALPN TLS policy** (`LazyConfigAcceptor`) — the linchpin; prototype first.
2. **Reverse SSH tunnel over TLS** *(decided)* — `russh` transport runs inside the relay's mTLS
   `tokio-rustls` stream; SSH channels are the per-request mux. Design must specify: which peer is the
   SSH server (relay is the connection initiator), how inner SSH auth binds to the already-verified TLS
   cert (likely `none`/echo since TLS mTLS is the trust boundary), the channel-open type and route
   payload framing (length-prefixed app-cert DER), and keepalive/reconnect tuning. No Go wire
   compatibility is required (clean-room Rust relay + proxy).
3. **Two distinct `russh` roles** — (a) the reverse-tunnel transport/mux (this section), and (b) the SSH
   *access* service (real exec/shell/pty/sftp on nodes + the proxy SSH handler). They share the crate but
   are separate components; design must keep them decoupled.
4. **WebAuthn** — admin-registered, assertion-only, sign-count + rpIdHash/origin checks. Evaluate
   `webauthn-rs` vs a focused custom verifier (the Go model is narrow).
5. **Custom X.509 OID extensions** (roles/traits/route-to-app/renewable/pinned-ip) — verify `rcgen`
   can emit and `x509-parser` can read them.
6. **Auth API transport** — auth speaks plain HTTP *inside* the proxy's `pathward-auth` tunnel; design
   the in-process vs over-socket boundary for combined `auth,proxy` single-binary deployments.

**Explicitly in scope (parity target):** auth/proxy/ssh/kube/app/debug services; supervisor; memory +
sqlite + pg + dynamo backends; SSH/TLS/JWT CAs with rotation; RBAC; join/tokens (expiry, single-use,
allowlists, rate-limit); locks; connector (lifecycle, impersonation, multi-app); reverse tunnel +
relays; web auth (sessions, WebAuthn, OIDC, login tokens, app subdomains); SCIM users+groups; audit;
config; CLIs (`pathward`, `pathwardctl`, `connector`, `pathward-server`).

**Likely out of MVP scope (flag, phase later):** SPIFFE Workload API; SAML/GitHub SSO connectors
(OIDC first); BPF-enhanced session recording; trusted clusters / access-lists; WebAuthn attestation.

**Known limitations carried over (from `SECURITY.md`):** WebAuthn attestation not verified; SSH/Kube
not browser-accessible (HTTP apps only); SCIM bearer token is long-lived (store in a secret manager);
`PATHWARD_ENCRYPTION_KEY` must be stable in prod or state is unreadable after restart.

---

### Source documents consulted
`pathward/ARCHITECTURE.md`, `README.md`, `CONTEXT.md`, `SECURITY.md`, `QUICK_START.md`, `research.md`,
and `pathward/specs/{pathward-platform, pathward-completion, single-port-443, auth-security-hardening,
auth-security-hardening-impl, end-user-web-auth, web-auth-test-scaffold, tbot-credential-lifecycle,
tbot-rbac-impersonation, tbot-server-side-roles, tbot-multi-app, tbot-impersonation-hardening,
app-ssh-tcp-access, tcp-app-secure-tunnel, tcp-app-parity, tcp-app-comparative-eval,
agent-tcp-app-hardening, agent-service-parity}/{requirements,design,tasks}.md` plus their
`code_review_feedback` / `comparative-analysis` notes.