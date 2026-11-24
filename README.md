# pathwarden

**Certificate-based, RBAC-gated, single-port access to your internal apps, SSH hosts, and Kubernetes
clusters — including the ones behind a firewall.**

pathwarden is a high-concurrency reverse-SSH-tunnel and access proxy written in Rust. Users and
machines authenticate with short-lived certificates the cluster issues; every protocol is multiplexed
over a single TLS port; and the resources you protect never need an inbound port — a lightweight
**relay** next to each resource dials *out* to pathwarden and serves traffic back through a reverse
tunnel.

> New to the internals? Read [`ARCHITECTURE.md`](ARCHITECTURE.md) for the system design, and each
> component's `DESIGN.md` for implementation detail.

## Documentation

The [`docs/`](docs/README.md) set is the operator- and evaluator-facing documentation:

- [Quickstart](docs/quickstart.md) — a working cluster and one reachable resource, single binary or Helm.
- [Admin guide](docs/admin-guide.md) — configuration, roles, join methods, SSO, recording, session controls.
- [PathWarden vs Teleport](docs/pathwarden-vs-teleport.md) — an honest, verified capability comparison.
- [Migrating from Teleport](docs/migrating-from-teleport.md) — import an existing Teleport RBAC config.
- [Threat model](docs/threat-model.md) — trust boundaries, mitigations, and residual risks (v1.0 self-assessment).

---

## Why pathwarden

- **One open port.** The proxy listens on a single TLS port (default `:443`). The auth API, reverse
  tunnels, app/SSH/Kube proxying, and the browser UI are all demultiplexed by ALPN. Nothing else is
  exposed.
- **Certificates are identity.** No passwords or bearer secrets in request bodies. Roles, traits, IP
  pins, and routing are embedded in the certificate the CA mints, and every hop re-verifies them.
- **Reach firewalled resources safely.** Relays make *outbound-only* connections. pathwarden never
  initiates a connection to your internal network.
- **Short-lived everything.** TLS leaves, SSH certs, and app JWTs are all minted on demand with
  capped TTLs. Revocation (`lock`) is immediate and tears down live sessions.
- **Built to be trusted.** Fail-closed error handling, deny-by-default RBAC, sealed CA keys, no
  `unsafe`, and no `unwrap`/`panic` in production code paths.

## Use cases

- **Zero-trust application access** — give users TCP or HTTP access to internal services (databases,
  dashboards, admin panels) without a VPN, with per-request JWT injection for HTTP upstreams.
- **Certificate-based SSH** — issue short-lived SSH certificates for host access, with source-IP
  pinning and immediate lock-out.
- **Kubernetes access** — front the API server and map pathwarden roles to Kubernetes impersonation
  (`Impersonate-User`/`Impersonate-Group`).
- **Machine / workload identity** — the `connector` agent gives CI jobs and services rotating,
  per-app credentials derived from a bounded "bot" identity.
- **Browser SSO** — OIDC authorization-code login with optional WebAuthn second factor.

---

## How it works (in 60 seconds)

```
 user ──TLS:443 (ALPN pathward-proxy-app, app cert)──► proxy ──opens SSH channel──► relay ──► your app
                                                          ▲                            │
 relay ──TLS:443 (ALPN pathward-tunnel-tls, mTLS)─────────┘   (relay dialed OUT first) │
                                                                                        ▼
                                                                              tcp:// or http:// upstream
```

1. A **relay** runs next to your resource and dials the proxy, establishing one mutually-authenticated
   TLS stream. Inside it, the relay becomes an SSH server the proxy can open channels toward.
2. A **user** connects to the same `:443` with an **app certificate**. The proxy opens an SSH channel
   to the relay; the relay re-verifies the cert, then bridges the connection to your upstream.
3. The **auth service** (also behind `:443`) is the CA and RBAC decision point: it handles joins,
   issues certificates, and enforces locks.

The whole control plane is a single binary, **`pathward-server`**.

---

## Install

### Prerequisites
- **Rust 1.96+** (stable). Install via [rustup](https://rustup.rs).
- A Unix-like OS (Linux/macOS) with a C toolchain for native dependencies, including AWS-LC for SAML. The SAML integration tests also require the `openssl` executable to generate disposable keys and certificates.

### Build from source
```bash
git clone <this-repo> pathwarden
cd pathwarden
cargo build --release
```

This produces six binaries in `target/release/`:

| Binary | Who runs it | Purpose |
|---|---|---|
| `pathward-server` | operator (control plane) | Runs Auth + Proxy + Debug. The CA and ingress. |
| `relay` | next to an app/host | Reverse-tunnel agent; bridges proxy → your upstream. |
| `connector` | a workload/CI host | Machine-identity agent; writes per-app certs to disk, optionally forwards local TCP through the cluster. |
| `pathward` | end users | CLI to log in and get app/SSH/Kube credentials. |
| `pathwardctl` | admins | CLI to lock users, rotate the CA, read the audit log, and manage RBAC roles. |
| `pathward-mock` | integration tests | Plain-TCP echo responder / sustained initiator for exercising the full traffic path (see [`deploy/`](deploy/README.md)). |

> The optional DynamoDB backend lives in `crates/backend-dynamo` and is **excluded from the default
> build** (it pulls in the AWS SDK). Build it on demand with
> `cargo build --manifest-path crates/backend-dynamo/Cargo.toml`.

---

## Quickstart (local, single host)

This mirrors the end-to-end test in [`test/e2e.sh`](test/e2e.sh).

**1. Start the control plane.** For a local demo, point it at loopback and ask it to write a
bootstrap admin certificate:

```bash
export PATHWARD_JOIN_TOKEN=dev-secret
export PATHWARD_PROXY_LISTEN_ADDR=127.0.0.1:8443
export PATHWARD_DEBUG_LISTEN_ADDR=127.0.0.1:3434
export PATHWARD_BOOTSTRAP_ADMIN_DIR=./admin        # writes admin-cert.pem, admin-key.pem, trust.json, bootstrap-ca.pem
export PATHWARD_ENCRYPTION_KEY=$(openssl rand -hex 32)   # seals CA keys at rest

./target/release/pathward-server
```

**2. Run a relay** next to something to expose (here, a local web server on `:8080`). The
`--proxy-sni` must match the proxy certificate's hostname (derived from `PATHWARD_PROXY_PUBLIC_ADDR`,
default `localhost`):

```bash
./target/release/relay \
  --proxy-addr localhost:8443 --proxy-sni localhost \
  --token dev-secret --node-name relay-1 --ca ./admin/bootstrap-ca.pem \
  --app-name web --app-uri http://127.0.0.1:8080
```

The relay joins, registers itself in inventory, and opens the reverse tunnel. The server logs
`relay tunnel registered`.

**3. Log in as a user and get credentials:**

```bash
./target/release/pathward --proxy-addr localhost:8443 login --token dev-secret --node-name laptop --ca ./admin/bootstrap-ca.pem
./target/release/pathward --proxy-addr localhost:8443 whoami           # decodes your cert identity
./target/release/pathward --proxy-addr localhost:8443 app --name web   # mint an app JWT
./target/release/pathward --proxy-addr localhost:8443 ssh alice@node-1 # mint an SSH cert + print the ssh command
```

Credentials are stored under `~/.pathward/keys/<cluster>/` (private keys `0600`).
Enrollment requires an out-of-band root CA (`--ca`, or `PATHWARD_ROOT_CA` for agents and login).
The local bootstrap directory supplies it for this single-host example. Remote deployments must
provision the anchor before joining; no client fetches its initial trust over unverified TLS.

**4. Administer the cluster** with the bootstrap admin cert:

```bash
CTL="./target/release/pathwardctl --proxy-addr localhost:8443 --cert ./admin/admin-cert.pem --key ./admin/admin-key.pem --trust ./admin/trust.json"
$CTL lock create --user alice --reason "incident-123"   # instant revocation
$CTL audit --kind lock.created                          # read the audit log
$CTL ca rotate --ca-type tls                            # prepare a durable rotation
$CTL ca status --ca-type tls                            # phase, deadlines, pending consumers
```

`bootstrap-ca.pem` authenticates initial enrollment only. Successful enrollment installs
private `trust.json`: a finite signed trust view plus an independently enrolled recovery
credential. Normal requests never fall back to the bootstrap root or an expired view.
Keep `trust.json` private alongside the source key; legacy stores without it require
authenticated re-enrollment. Operators use `--trust`, not the former `--ca` flag.

Rotation progresses through `Stable`, `Prepared`, `Committed`, `Retiring`, and `Retired`.
Prepared keys do not authorize traffic. The proxy durably retains its old-root serving
identity until all issued old-only views have expired, including across restart, then
presents its staged replacement. The fixed overlap cutoff rejects old authentication
keys even when cleanup or consumer acknowledgements are incomplete. Recovery failures
leave expired consumers unready; historical recording keys never re-enter live trust.

`pathward kube` now runs an owned loopback proxy with a short-lived derived Kubernetes
identity; `--proxy` selects the remote relay route using the logged-in identity. Keep
the process running while using its generated kubeconfig. The kubeconfig contains only
the local endpoint, not reusable credentials or a static CA bundle. Held connections
close at their original source/trust deadline; refreshing trust does not extend them.

---

## Configuration

pathwarden is configured by environment variables (and an optional config file). Below are the real
flags and variables for each binary.

### `pathward-server` (environment)
| Variable | Default | Purpose |
|---|---|---|
| `PATHWARD_CLUSTER_NAME` | `pathwarden` | Cluster name (embedded in certs). |
| `PATHWARD_PROXY_LISTEN_ADDR` | `0.0.0.0:443` | The single public TLS port. |
| `PATHWARD_PROXY_PUBLIC_ADDR` | `localhost` | Public hostname; its host part becomes the proxy cert hostname **and** the WebAuthn RP ID. |
| `PATHWARD_DEBUG_LISTEN_ADDR` | `127.0.0.1:3434` | Health/metrics/log-level (keep on localhost). |
| `PATHWARD_ENCRYPTION_KEY` | *(unset → ephemeral, warns)* | Seals CA private keys at rest (HKDF→AES-256-GCM). **Set this in production.** |
| `PATHWARD_JOIN_TOKEN` | `dev-token` | The join token agents/users present. |
| `PATHWARD_JOIN_ROLES` | `node,app,proxy,bot` | Roles granted by the join token. |
| `PATHWARD_BOOTSTRAP_ADMIN_DIR` | *(unset)* | If set, writes a 24h admin cert/key here at startup (dev/bootstrap). |
| `RUST_LOG` | `info` | Log verbosity (`tracing`). |

`pathward-server` also accepts `--config <path>` to load a strict YAML file
(see [`crates/config/DESIGN.md`](crates/config/DESIGN.md)); env variables override file values using
the `PATHWARD_<SECTION>_<KEY>` convention.

> **Production note:** set `PATHWARD_ENCRYPTION_KEY` to a stable 32-byte secret (otherwise CA keys are
> lost on restart), front the auth service with the proxy rather than exposing `:3025`, replace the
> default join token, and put real persistence behind the `Backend` trait (the bundled server uses an
> in-memory backend; SQLite/Postgres adapters are available — see
> [`crates/backend/DESIGN.md`](crates/backend/DESIGN.md)).

### `pathward` (end-user CLI)
- Global: `--auth-addr` (default `127.0.0.1:3025`), `--cluster` (default `pathwarden`; selects the key dir).
- `login [--token <t>] [--node-name <n>] [--browser]` — token join, or `--browser` for OIDC SSO (polls a login token).
- `whoami` — decode the stored certificate's identity.
- `app --name <app>` — mint an application JWT.
- `ssh <USER@NODE>` — mint an SSH cert and print the `ssh -i …` command to use it.
- `kube` — mint a client cert/key for Kubernetes access.

### `pathwardctl` (admin CLI)
- Global: `--auth-addr` (default `127.0.0.1:3025`), `--cert <path>` (or `PATHWARDCTL_CERT`; **required** — your admin cert).
- `lock create --user <u> [--reason <r>]` / `lock delete --user <u>` — revoke / restore access.
- `ca rotate [--ca-type tls|ssh|jwt]` — rotate a CA key (default `tls`).
- `audit [--kind <k>] [--limit <n>]` — read the audit log (default limit 50).
- `role create <name> --allow <resource[,resource]:action[,action]>…` / `role ls` / `role rm <name>` — manage editable RBAC roles (the same roles the admin console edits).
- `pathway list` / `pathway delete <id>` — administer Pathways across all owners.
- `federation …` — trusted-cluster (root/leaf) operations (`token`, `ls`, `rm`, `join`, `trusted`, `untrust`). `token` prints the join token plus the leaf-join coordinates (cluster name, root + tunnel address).
- `relay create (--config <relay.yaml> | --node-name <n> --app <name=uri>…) --role <r,…> [--ttl-secs <n>]` / `relay ls` — provision a relay from the same strict YAML consumed by the relay runtime, or from explicit node/app arguments. The modes are mutually exclusive. The command stores the definition, mints a single-use expiring join token, and prints generated YAML + token.

### Admin web console (`/web`)
- The control plane serves a SvelteKit admin console on the proxy ingress (`https://<proxy>/web/`). Its **Resources** area shows a summary (counts of Relays, Connectors, Pathways, Remote clusters) and a page per type, with guided creation flows: **Add Relay** (mints a single-use join token + generates the relay YAML, shown once), **Add Pathway**, and a **Remote clusters** flow that assembles a full leaf-join config (Helm values + `pathwardctl federation join`).
- Every console action the CLI also exposes runs the **same internal code** (`crates/adminops`), so the two interfaces never drift in behavior, validation, or audit. Secrets are returned once and never written into any generated YAML/ConfigMap.

### `relay` (app reverse-tunnel agent)
- `--config <file.yaml>` — the source of truth for non-secret settings (`proxy_addr`, `proxy_sni`, `node_name`, `apps: [{name, uri, tcp_ports?}]`). See [`examples/config/relay.yaml`](examples/config/relay.yaml). The config and a join token can also be generated for you by `pathwardctl relay create` or the admin console's Add Relay.
- `--token` (or `PATHWARD_JOIN_TOKEN`, required) — the secret, never in the config file.
- CLI overrides (take precedence over the file): `--proxy-addr`, `--proxy-sni`, `--node-name`, and `--app-name` + `--app-uri` (a single app).

### `connector` (machine-identity agent)
- `--config <file.yaml>` — the source of truth (`proxy_addr`, `proxy_sni`, `bot_name`, `destination_dir`, `renew_secs`, `apps: [{name, roles}]`, `forwards: [{app, port}]`). See [`examples/config/connector.yaml`](examples/config/connector.yaml).
- `--token` (or `PATHWARD_JOIN_TOKEN`, required) — the secret, never in the config file.
- CLI overrides: `--proxy-addr`, `--proxy-sni`, `--bot-name`, `--dest-dir`, `--renew-secs`, repeatable `--app <name:role1,role2>` and `--forward <app=host:port>` (any given replace the file's lists), and `--once` (join + write once, then exit).
- A `--forward` binds a local plain-TCP listener and bridges each connection through the cluster as a proxy-app client for `app`, so a service in front of the connector stays transport-agnostic.
- On each `renew_secs` interval the connector **re-joins** (refreshing its server-side record so the admin console shows accurate online/last-seen state), falling back to a plain credential renewal if a re-join momentarily fails — forwarding is never interrupted while the bot holds valid roles.

### `pathward-mock` (integration-test traffic service)
- `respond --bind <host:port>… [--health <addr>] [--config <file.yaml>]` — echo every byte received (stands in for a service behind a relay).
- `initiate --target <name=host:port>… [--interval-ms <n>] [--read-timeout-ms <n>] [--payload <s>] [--health <addr>] [--config <file.yaml>]` — open plain-TCP connections, send a payload, verify the echo, and sustain it (stands in for a service in front of a connector). Both roles are pure plain TCP; see [`deploy/`](deploy/README.md) for the end-to-end harness.

---

## Operating notes

- **Health & metrics.** `GET /healthz` (200/503), `GET /metrics` (Prometheus), and `PUT /log-level`
  are served on `PATHWARD_DEBUG_LISTEN_ADDR` — keep it bound to localhost.
- **Graceful shutdown.** `SIGINT`/`SIGTERM` cancel all services and drain within ~30s.
- **Revocation is immediate.** `pathwardctl lock create` denies new issuance and cancels live app
  sessions for that user.
- **CA key rotation is graceful.** After `ca rotate`, both old and new keys verify during the grace
  window so existing certs keep working until they expire.

## Security model (summary)

- Identity is read **only** from CA-signed certificate material, never from request bodies.
- The reverse tunnel's trust boundary is the outer **mTLS**; the app certificate inside each channel
  is independently re-verified on the relay.
- Everything fails **closed**: backend errors deny access, unknown ALPN is dropped, RBAC is
  deny-by-default, join tokens are single-use and rate-limited.
- CA private keys are sealed with AES-256-GCM; the whole workspace is `forbid(unsafe_code)` and free
  of `unwrap`/`expect`/`panic` in production paths.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) §6 for the full trust model.

---

## Project layout

```
crates/      deep library modules (errs, config, identity, mux, audit, backend[-*],
             ca, authclient, connector, rbac, join, adminops, locks, inventory,
             session, recording, websession, webauthn, sso, scim, tunnel)
services/    thin service wiring (auth, proxy, app, ssh, kube, supervisor, debug,
             webadmin — the admin console API + embedded SvelteKit SPA)
bins/        executables (pathward-server, pathward, pathwardctl, relay, connector,
             pathward-mock)
examples/    reference config files (examples/config/*.yaml) for each service
specs/       the requirements / design / tasks spec for the Rust port
test/        e2e.sh — full end-to-end test against the real binaries
deploy/      container images + Helm chart + kind integration scripts (incl. the
             mock-traffic two-workflow e2e)
```

Each crate and service has a `DESIGN.md`; the system-level view is in
[`ARCHITECTURE.md`](ARCHITECTURE.md).

## Development

```bash
cargo test --workspace            # ~206 tests
cargo clippy --workspace --all-targets -- -D warnings
bash scripts/check-no-panic.sh    # enforces no unwrap/expect/panic in non-test code
bash test/e2e.sh                  # full end-to-end smoke against the real binaries
```

## Security

Found a vulnerability? Do not open a public issue — report it privately per [`SECURITY.md`](./SECURITY.md).

## Contributing

Contributions are welcome. External contributions require signing a Contributor License Agreement (a
license grant, not a copyright assignment) and a DCO sign-off. See [`CONTRIBUTING.md`](./CONTRIBUTING.md)
and the [Individual](./CLA/INDIVIDUAL.md) / [Corporate](./CLA/CORPORATE.md) CLAs.

## License

PathWarden is **fair source**, released under the [Functional Source License, Version 1.1, Apache 2.0
Future License](./LICENSE) (`FSL-1.1-ALv2`). You may use, copy, modify, and redistribute the source for
any purpose except a **Competing Use** (offering it to others as a substitute for PathWarden). Internal
use, non-commercial education and research, and professional services to licensees are expressly
permitted.

Every release additionally converts to the **Apache License, Version 2.0** on the **second anniversary**
of its publication — a fixed, parameter-free grant with nothing that can be tightened later.

This is source-available / fair source, **not** an OSI-approved "open source" license; please describe
it as such. Full terms are in [`LICENSE`](./LICENSE).
