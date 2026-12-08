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

- [Install from scratch](docs/quickstart.md) — start an independent cluster and enroll an app relay. The standalone Helm deployment does not require an IdP or an existing Teleport cluster.
- [Admin guide](docs/admin-guide.md) — configuration, roles, join methods, SSO, recording, session controls.
- [Migrate from Teleport](docs/migrating-from-teleport.md) — build a separate destination, re-author access policy, verify allow **and** deny, and move one cohort with a way back. No export is required.
- [Supported migration profiles and release limits](docs/wp9-release.md) — what has been exercised, what must stay on the source, and what still needs operator qualification.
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
- **Browser SSO** — configure a named OIDC or solicited SAML login. For Okta SAML, use a new IdP registration and the [operator worksheet](docs/okta-saml-worksheet.md).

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

For operator deployment, follow the [installation walkthrough](docs/quickstart.md). Use [`pathwarden-cluster`](deploy/helm/pathwarden-cluster/README.md) for Auth/Proxy and [`pathwarden-kube-agent`](deploy/helm/pathwarden-kube-agent/README.md) for an app relay. The combined `deploy/helm/pathwarden` chart is a local integration harness, not the install or migration path.

### Prerequisites
- **Rust 1.96+** (stable). Install via [rustup](https://rustup.rs).
- A Unix-like OS (Linux/macOS) with a C toolchain for native dependencies, including AWS-LC for SAML. The SAML integration tests also require the `openssl` executable to generate disposable keys and certificates.

### Build from source
```bash
# From the root of a checkout of the desired revision:
cargo build --release
```

Operator and test binaries include the following (under `target/release/` unless `CARGO_TARGET_DIR` is set):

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

## First login and enrollment

Use the [quickstart](docs/quickstart.md) for the install sequence and the [client guide](docs/wp6-clients.md) for the first login. Compare the native CA fingerprint through a trusted administrative channel before enrollment. A successful browser TLS check does not validate native ALPN. Keep the recovery administrator, ordinary user and machine identities separate.

For a machine calling a TCP service, put the `connector` next to the caller and the `relay` next to the receiver. Register the receiver as an app, grant the bot only its required impersonation role, and bind the connector's plaintext forward to loopback. Verify a fresh request against a receiver-side marker; a Ready pod or a minted app credential is not proof of delivery. See [machine clients](docs/wp6-clients.md#machines-consume-a-bot-identity-not-a-relay-token) and the [pod-loss qualification boundary](docs/wp7-availability.md).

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

Start with the [v2 server, relay and SAML examples](examples/config/README.md). The [admin guide](docs/admin-guide.md#1-configuration-model) explains bootstrap settings, environment overrides and accepted backend policy.

### `pathward-server` (environment)
| Variable | Default | Purpose |
|---|---|---|
| `PATHWARD_CLUSTER_NAME` | `pathwarden` | Cluster name (embedded in certs). |
| `PATHWARD_PROXY_LISTEN_ADDR` | `0.0.0.0:443` | The single public TLS port. |
| `PATHWARD_PROXY_PUBLIC_ADDR` | `localhost` | Public hostname; its host part becomes the proxy cert hostname **and** the WebAuthn RP ID. |
| `PATHWARD_DEBUG_LISTEN_ADDR` | `127.0.0.1:3434` | Health/metrics/log-level (keep on localhost). |
| `PATHWARD_ENCRYPTION_KEY` | Required outside dev mode | Stable key for sealing CA material. Back it up separately from the backend; do not regenerate it on restart. |
| `PATHWARD_JOIN_TOKEN` | `dev-token` if not configured | Configure a private bootstrap token. Do not distribute the authority Secret to relays or connectors. |
| `PATHWARD_JOIN_ROLES` | `node,app,proxy,bot` for environment-only startup | The standalone chart narrows its bootstrap role to `app`. Enroll workloads with separately scoped authority. |
| `PATHWARD_BOOTSTRAP_ADMIN_DIR` | *(unset)* | If set, writes a 24h admin cert/key here at startup (dev/bootstrap). |
| `RUST_LOG` | `info` | Log verbosity (`tracing`). |

`pathward-server` also accepts `--config <path>` to load a strict YAML file
(see [`crates/config/DESIGN.md`](crates/config/DESIGN.md)); env variables override file values using
the `PATHWARD_<SECTION>_<KEY>` convention.

Outside dev mode, the server defaults to durable SQLite; `PATHWARD_PG_URL` selects PostgreSQL. The supported Helm installation uses one server. Shared storage alone does not provide HA; the [two-pod profile](docs/wp7-availability.md) is for qualification only.

### `pathward` (end-user CLI)
- Global: `--proxy-addr` (default `127.0.0.1:443`), `--cluster` (default `pathwarden`; selects the key directory).
- `login --browser --auth <name> --ca <native-ca.pem>` — select a configured connector, or use `--auth local` for independent recovery.
- `whoami` — decode the stored certificate's identity.
- `app --name <app>` — mint an application JWT.
- `ssh <USER@NODE>` — mint an SSH cert and print the `ssh -i …` command to use it.
- `kube` — run a loopback Kubernetes proxy and write its kubeconfig; this requires a separately configured Kubernetes target, not the Helm app agent.

### `pathwardctl` (admin CLI)
- Global: `--proxy-addr` (default `127.0.0.1:443`); for authenticated operations supply `--cert`, `--key` and `--trust` from the destination operator profile.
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
- `--config <file.yaml>` — for new installations use the [v2 agent file](examples/config/agent.yaml); the [flat relay file](examples/config/relay.yaml) is the older form. Use the same reviewed config for `pathwardctl relay create --config` and the running relay.
- `--token` (or `PATHWARD_JOIN_TOKEN`, required) — the secret, never in the config file.
- CLI overrides (take precedence over the file): `--proxy-addr`, `--proxy-sni`, `--node-name`, and `--app-name` + `--app-uri` (a single app).

### `connector` (machine-identity agent)
- `--config <file.yaml>` — the source of truth (`proxy_addr`, `proxy_sni`, `bot_name`, `destination_dir`, `renew_secs`, `apps: [{name, roles}]`, `forwards: [{app, port}]`). See [`examples/config/connector.yaml`](examples/config/connector.yaml).
- `--token` (or `PATHWARD_JOIN_TOKEN`, required) — the secret, never in the config file.
- CLI overrides: `--proxy-addr`, `--proxy-sni`, `--bot-name`, `--dest-dir`, `--renew-secs`, repeatable `--app <name:role1,role2>` and `--forward <app=host:port>` (any given replace the file's lists), and `--once` (join + write once, then exit).
- A `--forward` binds a local plain-TCP listener and bridges each connection through the cluster as a proxy-app client for `app`, so a service in front of the connector stays transport-agnostic.
- Enrollment and renewal are distinct. A running connector renews using its bot identity, not by replaying its join token. App issuance waits for an already-due bot renewal. An expired identity is not a valid fallback; see the [credential lifecycle](crates/connector/DESIGN.md).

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
- New clusters use **ML-DSA-87** by default to sign private TLS and recovery certificates.
  Clients using those certificates must support ML-DSA-87. SSH certificates still use Ed25519,
  and application JWTs use ES256.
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
