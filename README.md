<p align="center">
  <img src="docs/assets/path-warden-banner.png" width="1280" alt="Path-Warden — Zero-trust access. One secure way in." />
</p>

> **Give a caller access to one private service without giving it access to the network.**

# Pathwarden

Pathwarden is a certificate-based access proxy written in Rust. A relay beside a private service opens an outbound tunnel to the cluster. Users and workloads connect to the cluster on a single TLS port, and their roles determine which resources they can reach. The service itself needs no public listener.

## What is Pathwarden

Access to private services is usually granted by network position: a VPN, a bastion or an allow-listed range. Anything that reaches the network can attempt to reach everything on it, long-lived credentials outlive their purpose, and removing a user does not end the sessions they already hold.

Pathwarden replaces network position with a verified identity and a certificate that expires in minutes and names exactly one resource. Authorization is checked when the certificate is issued and again when the connection is brokered, so revocation takes effect on live sessions.

```text
caller → connector on loopback → Pathwarden cluster → relay → private service
                                                      ↑
                                the relay opened this tunnel outbound
```

For the full model, read [What is Pathwarden](https://path-warden.github.io/pathwarden/introduction/what-is-pathwarden.html) (`docs/introduction/what-is-pathwarden.md`) and [How it works](https://path-warden.github.io/pathwarden/introduction/how-it-works.html) (`docs/introduction/how-it-works.md`).

## What you can do

| Product area | What it covers | Documentation |
|---|---|---|
| Zero Trust Access | Short-lived access to applications, SSH hosts and Kubernetes clusters, with roles, multi-factor checks, locks and audit. | [Zero Trust Access](https://path-warden.github.io/pathwarden/zero-trust-access/) `docs/zero-trust-access/index.md` |
| Workload Identity | Bounded identities for workloads and CI, joined by platform credentials rather than copied secrets. | [Workload Identity](https://path-warden.github.io/pathwarden/workload-identity/) `docs/workload-identity/index.md` |
| Identity Governance and Security | Workforce synchronization, security practices and the threat model. | [Identity Governance and Security](https://path-warden.github.io/pathwarden/identity-governance-and-security/) `docs/identity-governance-and-security/index.md` |
| Pathways | Ephemeral virtualized targets created on demand and destroyed after use, with no standing host to trust. | [Zero Trust Access](https://path-warden.github.io/pathwarden/zero-trust-access/) `docs/zero-trust-access/index.md` |

[Capability status](https://path-warden.github.io/pathwarden/introduction/capability-status.html) (`docs/introduction/capability-status.md`) lists every capability with its current state and the evidence behind it, including what is not available.

## Get started

1. [Deploy a cluster](https://path-warden.github.io/pathwarden/get-started/1-deploy-a-cluster.html) (`docs/get-started/1-deploy-a-cluster.md`) — install the control plane, verify browser and native trust, and test administrator recovery. No identity provider needed.
2. [Connect a resource](https://path-warden.github.io/pathwarden/get-started/2-connect-a-resource.html) (`docs/get-started/2-connect-a-resource.md`) — register one upstream address and enrol a relay with a scoped join token.
3. [Manage access](https://path-warden.github.io/pathwarden/get-started/3-manage-access.html) (`docs/get-started/3-manage-access.md`) — write a role, then confirm both an allowed and a denied caller.
4. [Set up single sign-on](https://path-warden.github.io/pathwarden/get-started/4-set-up-single-sign-on.html) (`docs/get-started/4-set-up-single-sign-on.md`) — add a connector, keeping a local recovery login that you have tested independently.
5. [Review audit](https://path-warden.github.io/pathwarden/get-started/5-review-audit.html) (`docs/get-started/5-review-audit.md`) — read the events the previous steps produced and confirm both the allow and the denial were recorded.

Evaluating on one machine first? [Local evaluation](https://path-warden.github.io/pathwarden/get-started/local-evaluation.html) (`docs/get-started/local-evaluation.md`) runs the whole control plane as a single binary with no Kubernetes.

**Coming from Teleport?** Start with [Migrate from Teleport](https://path-warden.github.io/pathwarden/get-started/migrate-from-teleport.html) (`docs/get-started/migrate-from-teleport.md`), which builds an independent destination and moves one cohort at a time rather than upgrading in place.

## Install

Download a signed release for Linux on amd64 or arm64 from the [GitHub releases page](https://github.com/path-warden/pathwarden/releases):

```sh
curl -LO https://github.com/path-warden/pathwarden/releases/latest/download/pathwarden-linux-amd64.tar.gz
tar xf pathwarden-linux-amd64.tar.gz
```

Or install the cluster chart from the `ghcr.io/path-warden` namespace:

```sh
helm install pathwarden oci://ghcr.io/path-warden/charts/pathwarden-cluster --create-namespace --namespace pathwarden
```

Prerequisites, the other charts, building from source and the supported deployment profiles are covered in [Installation and Configuration](https://path-warden.github.io/pathwarden/installation/) (`docs/installation/index.md`). A Git tag alone does not mean a chart was published; check the [package list for your release](RELEASING.md#install-a-published-version).

## Documentation map

- [Introduction](https://path-warden.github.io/pathwarden/introduction/) (`docs/introduction/index.md`) — what Pathwarden is, its use cases, capability status and license.
- [Get Started](https://path-warden.github.io/pathwarden/get-started/) (`docs/get-started/index.md`) — the first deployment and the migration guide.
- [Core Concepts](https://path-warden.github.io/pathwarden/core-concepts/) (`docs/core-concepts/index.md`) — the ideas the guides rely on.
- [Installation and Configuration](https://path-warden.github.io/pathwarden/installation/) (`docs/installation/index.md`) — install methods, configuration and day-two operations.
- [User Guides](https://path-warden.github.io/pathwarden/user-guides/) (`docs/user-guides/index.md`) — everyday tasks for clients and operators.
- [Zero Trust Access](https://path-warden.github.io/pathwarden/zero-trust-access/) (`docs/zero-trust-access/index.md`) — enrolling resources, access controls, single sign-on and audit.
- [Workload Identity](https://path-warden.github.io/pathwarden/workload-identity/) (`docs/workload-identity/index.md`) — identities for workloads and machines.
- [Identity Governance and Security](https://path-warden.github.io/pathwarden/identity-governance-and-security/) (`docs/identity-governance-and-security/index.md`) — governance, security practices and the threat model.
- [Reference](https://path-warden.github.io/pathwarden/reference/) (`docs/reference/index.md`) — CLI, configuration and API reference, versioning policy and qualification evidence.

## Development

The [architecture guide](ARCHITECTURE.md) maps the library crates, services and binaries. The [deployment harness](deploy/README.md) exercises the full traffic path with a test caller and receiver, and [annotated configuration examples](examples/config/README.md) show each component's configuration file.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the CLA and DCO requirements.

## Security

Report vulnerabilities privately using [SECURITY.md](SECURITY.md), not a public issue. Pathwarden has not had an external security audit; the [threat model](https://path-warden.github.io/pathwarden/identity-governance-and-security/security/threat-model.html) (`docs/identity-governance-and-security/security/threat-model.md`) records the trust boundaries, the self-assessment and the residual risks.

Verify the cluster certificate authority fingerprint through an administrative channel you already trust before enrolling anything, and never read it from the connection being established.

## License

Pathwarden is **fair source**, not OSI-approved open source. The [Functional Source License 1.1 with Apache 2.0 Future License](LICENSE) permits use, modification and redistribution for any purpose other than a Competing Use, as the license defines it. Each release becomes available under Apache 2.0 on the second anniversary of its publication.

[Licensing](https://path-warden.github.io/pathwarden/introduction/licensing.html) (`docs/introduction/licensing.md`) explains what that permits in practice.
