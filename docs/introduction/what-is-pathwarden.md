<!-- doc: concept -->
# What is Pathwarden

Pathwarden is a certificate-based access proxy. It gives a person or a workload access to one private service without putting that caller on the network the service runs in.

## The problem it solves

Most private services were never designed to authenticate the people who reach them. Access is granted by network position instead: a VPN, a bastion host, a peered subnet or an allow-listed address range. Anything that reaches the network can attempt to reach everything on it.

That model fails in three ways:

- **Access is coarse.** Admitting a caller to a subnet to reach one database also admits it to every other listener on that subnet.
- **Credentials outlive their purpose.** Long-lived keys, shared passwords and static tokens stay valid until somebody remembers to revoke them, and they are copied freely in the meantime.
- **Revocation is slow.** Removing a user from a directory does not end the sessions they already hold, and it does not invalidate a key they copied last month.

Pathwarden replaces network position with a verified identity and a short-lived certificate issued for one named resource.

## How Pathwarden answers it

Every caller authenticates to a control plane, which issues a certificate that expires in minutes. The certificate names the identity and the resources its role permits. There is no bearer secret to steal and no standing network route to abuse.

The private service keeps no public listener. A relay deployed alongside it opens an outbound tunnel to the control plane, so the only inbound connection a firewall has to permit is the one the relay itself makes. Callers reach the control plane on a single TLS port, and their role decides which resources they are routed to.

Because authorization is evaluated when a certificate is issued and again when a connection is brokered, revoking access takes effect on live sessions rather than at the next renewal.

## What it is not

Pathwarden is not a VPN and not a network overlay. It does not give a caller an address on a private network, and it does not move packets for anything other than the resources a role permits.

It is also not an identity provider. Pathwarden verifies who a caller is by trusting an external provider or a certificate it issued itself, then decides what that caller may reach. It does not store workforce passwords.

## Where to go next

- [How it works](how-it-works.md) describes the components and the path a connection takes.
- [Use cases](use-cases.md) covers the situations Pathwarden is built for.
- [Capability status](capability-status.md) lists what is available today and what is not.
- The [architecture guide](../../ARCHITECTURE.md) maps the crates and services for readers who want the implementation.
