<p align="center">
  <img src="docs/assets/path-warden-banner.png" width="1280" alt="Path-Warden — Zero-trust access. One secure way in." />
</p>

> **Give a caller access to one private service without giving it access to the network.**

# Pathwarden

Pathwarden is a certificate-based access proxy written in Rust. A relay beside a private service opens an outbound tunnel to the cluster. Users and workloads connect to the cluster on a single TLS port; their roles determine which resources they can reach. The service itself needs no public listener.

**[Install from scratch](docs/get-started/1-deploy-a-cluster.md)** · [Migrate from Teleport](docs/get-started/migrate-from-teleport.md) · [Operator documentation](docs/index.md)

---

## Why Pathwarden? A common use case

A worker needs to send records to a TCP receiver behind a firewall. Neither application speaks an identity protocol, and the worker should not have access to the receiver’s other services.

```text
worker → connector on loopback → Pathwarden cluster → relay → TCP receiver
                                                     ↑
                                 the relay opened the tunnel outbound
```

1. **At the receiver**, register the app name and upstream address in the [relay configuration](examples/config/agent.yaml). Enroll the relay with its own scoped join token.
2. **At the worker**, give the [connector](examples/config/connector.yaml) a separate bot identity allowed to request credentials for that app. Bind its TCP forward to loopback. The worker connects to that local port; the connector obtains and renews the credentials.
3. **Verify the policy and the route.** Send a request and check for a response identifiable as coming from the receiver. Then request an app outside the bot’s role and verify denial. A Ready pod or an issued certificate proves neither result.

> [!NOTE]
> The relay **serves** an app; the connector **consumes** it. They have different identities. Do not give either agent the cluster’s authority Secret.

## The core model

| Component | Where it runs | What it does |
|---|---|---|
| `pathward-server` | Control plane | Runs Auth and Proxy. Auth enrolls identities and issues short-lived credentials; Proxy routes connections according to the protocol negotiated on the TLS port. |
| `relay` | Network with access to the upstream | Opens a mutually authenticated reverse tunnel, verifies the app credential, and bridges authorized traffic to the configured address. |
| `connector` | Calling workload or CI host | Uses a bounded bot identity to obtain per-app credentials and, optionally, forward local TCP connections. |
| `pathward` | User workstation | Logs in and requests credentials for an app, SSH host, or separately configured Kubernetes target. |
| `pathwardctl` | Operator workstation | Provisions relays, manages roles and locks, rotates CAs, and queries audit events. The [admin console](docs/installation/configuration/server.md) also exposes operator workflows. |

### Human access and SSO

A user can sign in through a named OIDC or SAML connector. Authentication establishes who the user is; role mappings determine which apps they may access. For Okta, start with the [operations guide](docs/zero-trust-access/sso/okta.md). For solicited SAML, use the [registration worksheet](docs/zero-trust-access/sso/okta-saml.md) and test an allowed and a denied user before making the connector the default. Keep an independent local recovery login.

### Trust and revocation

Verify the cluster CA fingerprint through a trusted administrative channel before enrollment. Browser HTTPS and native client TLS use different trust paths. New clusters use ML-DSA-87 for private TLS and recovery certificates; a client advertising TLS 1.3 alone is not sufficient. After enrollment, protect the signed `trust.json` and private key together. See the [threat model](docs/identity-governance-and-security/security/threat-model.md) for the trust boundaries and the [client guide](docs/user-guides/log-in.md) for credential use and revocation.

---

## Installation

### Prerequisites

Building from source requires Rust 1.96 or newer, a Unix-like system and a C toolchain. The connector build also requires `protoc` with the standard Protobuf includes (`protobuf-compiler` on Debian/Ubuntu); installed release binaries do not. The SAML integration tests use the `openssl` executable. For Kubernetes, the [installation walkthrough](docs/get-started/1-deploy-a-cluster.md) lists the Helm 3, storage, DNS, and TLS requirements.

### Install a published release

For a version distributed through GitHub Actions, use its [GitHub Release](https://github.com/path-warden/pathwarden/releases) for signed Linux/amd64 and Linux/arm64 binaries. Images and OCI charts use the `ghcr.io/path-warden` namespace. Check the [package list for your release](RELEASING.md#install-a-published-version); a Git tag alone does not mean a chart has been published.

### Build from source

From the repository root:

```bash
cargo build --locked --release
```

The binaries are written to `target/release/` unless `CARGO_TARGET_DIR` is set. Build the native clients and container images from the same revision as the charts.

### Install with Helm

| Operator chart | Installs |
|---|---|
| [`pathwarden-cluster`](deploy/helm/pathwarden-cluster/README.md) | Auth and Proxy in one server, with persistent storage. |
| [`pathwarden-kube-agent`](deploy/helm/pathwarden-kube-agent/README.md) | An app relay using an operator-owned ConfigMap. It does **not** install a caller-side connector or grant Kubernetes API access. |
| [`pathwarden-connector`](deploy/helm/pathwarden-connector/README.md) | A caller-side TCP connector, or an opt-in configuration for an application-owned Workload API sidecar. The sidecar exposes a private Unix socket, not a Service. |

> [!IMPORTANT]
> Start with a fresh database and volume. The supported standalone chart runs one server; the [two-pod profile](docs/installation/operations/availability.md) is for qualification. `deploy/helm/pathwarden` is an integration fixture, not the operator install chart.

## Quick start

1. **Create the cluster.** Follow the [standalone walkthrough](docs/get-started/1-deploy-a-cluster.md) to prepare the Secrets, install the cluster chart, verify browser and native trust, and test local administrator recovery. No IdP is required for this step.
2. **Expose one app.** Set the upstream host and port in the relay configuration, issue a scoped join token, and install the workload chart. Keep the token outside the YAML.
3. **Connect a caller.** For TCP, follow the [machine client guide](docs/user-guides/log-in.md#machines-consume-a-bot-identity-not-a-relay-token). For interactive access, follow the [role examples](docs/zero-trust-access/access-controls/rbac.md) and verify that an unassigned user cannot access the app.

**Coming from Teleport?** Use the [migration guide](docs/get-started/migrate-from-teleport.md) to build an independent destination, re-author access policy, and move one cohort at a time. Start with the [supported profiles and release limits](docs/reference/teleport-compatibility/migration-release-boundaries.md), not a database copy or an in-place upgrade.

---

## Commands and configuration

| Task | Starting point |
|---|---|
| Configure the server, relay, or SAML resource | [Annotated configuration examples](examples/config/README.md) and [admin guide](docs/installation/configuration/server.md) |
| Issue a workload identity | [Kubernetes enrollment, verifier canary and cutover](docs/installation/configuration/server.md#native-workload-issuer-migration) for direct X.509 or JWT authentication; see the [qualified candidate](test/native-workload-issuer/evidence.md#wi11-release-candidate-qualification). |
| Enroll an app relay | `pathwardctl relay create --config <relay.yaml> --role <role>`; use the same reviewed file when starting the relay |
| Authenticate a user | `pathward login --browser --auth <name> --ca <native-ca.pem>`; see [client profiles](docs/user-guides/log-in.md) |
| Revoke a user’s access | `pathwardctl lock create --user <user>` with an authenticated operator profile |
| Check recovery and failover boundaries | [Standalone restore](docs/installation/operations/backup-and-restore.md) and [two-pod qualification](docs/installation/operations/availability.md) |

## Development

The [architecture guide](ARCHITECTURE.md) maps the library crates, services, and binaries. The [deployment harness](deploy/README.md) exercises the full traffic path with a test caller and receiver.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the CLA and DCO requirements. Report vulnerabilities privately using [SECURITY.md](SECURITY.md), not a public issue.

## License

Pathwarden is **fair source**, not OSI-approved open source. The [Functional Source License 1.1 with Apache 2.0 Future License](LICENSE) permits use, modification, and redistribution except for a Competing Use as defined in the license. Each release becomes available under Apache 2.0 on the second anniversary of its publication.
