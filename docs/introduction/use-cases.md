<!-- doc: concept -->
# Use cases

Pathwarden is built for situations where a caller needs one private resource and should not get the network around it. The cases below are the ones it serves today.

## One application to one service

A worker process needs to send records to a receiver behind a firewall. Neither program speaks an identity protocol, and the worker has no business reaching the receiver's other services.

The relay beside the receiver registers that one upstream address. The connector beside the worker holds a workload identity permitted to request credentials for that one application, and binds its forwarded port to loopback. The worker connects to a local port; the connector obtains and renews the credentials behind it.

Neither program is modified, and the worker gains no route to anything else in the receiver's network.

## Workforce access to internal tools

Staff need internal dashboards, admin panels and databases, and the usual answer is a VPN that admits everyone to a flat network.

Pathwarden routes each person to the applications their role names, after they sign in through the identity provider the organization already uses. Group membership maps to roles, so joining or leaving a team changes access without a separate review. Access ends when a certificate expires or when a lock is applied, not when someone remembers to revoke a key.

## Administrative access to servers and clusters

Operators need SSH on hosts and `kubectl` against clusters, and the shared key is usually the thing nobody wants to talk about.

Pathwarden issues short-lived SSH certificates and proxies the Kubernetes API, mapping a role to the impersonation the API server applies. A role may require a fresh multi-factor check before either is issued, and that check is recorded in the certificate itself. Sessions can be recorded for later playback. Removing someone ends their live sessions.

## Machine and CI credentials

A pipeline needs to reach a private service, and the convenient option is a long-lived token in a secret store.

Pathwarden gives the workload a bounded identity instead. On Kubernetes it joins using its ServiceAccount token, so no operator copies a secret anywhere. Credentials are issued for named applications only, are short-lived, and are renewed automatically. If a credential is used from somewhere it should not be, the identity can be locked.

## Ephemeral compute

Some work wants a clean machine that exists only for the duration of the task, with no persistent host to patch, inventory or trust.

Pathways are ephemeral virtualized targets that Pathwarden creates on demand and destroys afterwards. Access is granted to the Pathway rather than to a long-lived host, so there is no standing target to compromise between tasks.

## When Pathwarden is the wrong choice

Being honest about the boundaries saves evaluation time:

- **Protocol-aware database access** is not available. If per-query database auditing is the primary requirement, a tool built for it is a better fit. Pathwarden can forward a database port as a TCP application, without understanding the protocol.
- **Remote desktop access** is not available and is not planned.
- **Approval workflows** for just-in-time elevation are not available. Access is granted through roles, which means elevation is a role change rather than a request a reviewer approves.
- **Broad network connectivity** is not the goal. If callers genuinely need arbitrary access to a whole network, a VPN does that, and Pathwarden deliberately does not.

[Capability status](capability-status.md) lists every capability with its current state and the evidence behind it.
