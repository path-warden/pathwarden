<!-- doc: concept -->
# How it works

Pathwarden has a control plane, agents that sit beside resources or callers, and client programs that people and workloads run. This page explains what each one does and how a connection travels between them.

## The components

| Component | Where it runs | What it does |
|---|---|---|
| `pathward-server` | Control plane | Runs the Auth and Proxy services. Auth enrols identities and issues short-lived credentials; Proxy routes each connection according to the protocol negotiated on the TLS port. |
| `relay` | A network with access to the upstream service | Opens a mutually authenticated reverse tunnel to the control plane, verifies the credential presented for an application, and bridges authorized traffic to the configured address. |
| `connector` | The calling workload, or a CI host | Uses a bounded workload identity to obtain per-application credentials, and optionally forwards a local TCP port to the resource. |
| `pathward` | A user workstation | Logs a person in and requests credentials for an application, an SSH host or a configured Kubernetes target. |
| `pathwardctl` | An operator workstation | Provisions relays, manages roles and locks, rotates certificate authorities, and queries audit events. |

## The path a connection takes

A caller never connects to the private service directly. It connects to the control plane, which brokers the connection through the tunnel the relay already opened:

```text
caller → connector on loopback → Pathwarden control plane → relay → private service
                                                            ↑
                                      the relay opened this tunnel outbound
```

The direction of that tunnel is the point. The network holding the private service permits no inbound connections for Pathwarden to use. The relay reaches out, authenticates itself, and the control plane then has a path it can use to serve authorized callers.

## Identity and authorization

Authentication and authorization are separate decisions, made at different moments.

**Authentication** establishes who a caller is. A person signs in through a configured single sign-on connector, or with a local account kept for recovery. A workload presents a credential tied to the platform it runs on, such as a Kubernetes ServiceAccount token, rather than a secret an operator copied into its configuration.

**Authorization** decides what that caller may reach. Roles are deny-by-default: a role grants access to named resources or to resources carrying matching labels, and anything not granted is refused. The role is evaluated when a certificate is issued, and the Proxy evaluates it again when it brokers a connection.

## Certificates rather than secrets

Pathwarden issues a short-lived X.509 certificate for each session. The certificate is the credential; there is no token in a request body or header for an attacker to replay. It carries the identity, the permitted resources and, when a role requires a fresh multi-factor check, a claim recording that the check happened.

Two consequences follow. A stolen certificate is useful only until it expires, which is minutes rather than months. And revocation is immediate: a lock tears down the sessions a caller currently holds instead of waiting for the certificate to lapse.

## Trust establishment

Before any of this is safe, the caller has to know it is talking to the right control plane. Enrolment pins the cluster's certificate authority, and the fingerprint must be confirmed through an administrative channel you already trust rather than read from the connection being established.

Browser access and native client access use different trust paths, so both are verified separately during installation. The [threat model](../identity-governance-and-security/security/threat-model.md) records the trust boundaries and the residual risks.

## Where to go next

- [Deploy a cluster](../get-started/1-deploy-a-cluster.md) walks through a first installation.
- [Roles](../zero-trust-access/access-controls/rbac.md) shows how access policy is written.
- [Single sign-on](../zero-trust-access/sso/index.md) covers connecting an identity provider.
