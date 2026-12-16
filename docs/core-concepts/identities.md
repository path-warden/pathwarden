<!-- doc: concept -->
# Identities

An identity in Pathwarden is whatever a certificate says it is. There are four kinds of actor, and the rules differ most for machines, because a machine credential cannot be protected by a person noticing something is wrong.

## The four kinds of actor

**Users** are people. They authenticate through a single sign-on connector or a local account, and receive a TLS certificate carrying their roles and traits. The local account exists as the recovery path that does not depend on an external provider.

**Bots** are machine identities. A bot holds a renewable certificate whose roles are exactly `["bot"]` and nothing else, and the roles it may ever act as are recorded server-side when it joins.

**Relays** serve resources. A relay holds a certificate whose common name identifies it as `cluster/node`, which the proxy parses when the relay registers. A relay is authorized to *offer* applications; it is not authorized to consume them.

**Connectors** consume resources on behalf of a workload. A connector holds a bot identity and uses it to obtain per-application credentials. It re-joins at each renewal interval, which is what keeps its online state current in the console.

Relays and connectors are frequently confused because both sit next to something and both dial out. The distinction is directional: the relay **serves** an application, the connector **consumes** one. They have separate identities, and neither should ever hold the cluster's authority secret.

## The three-hop machine chain

A connector cannot act as a workload directly. It moves through three credentials, and each hop deliberately gives up something:

1. **Join** produces a bot certificate. It is renewable and carries the bot name. Its roles are only `["bot"]`, so it can reach nothing on its own.
2. **Impersonate** exchanges the bot certificate for one carrying real roles. The requested roles must be a subset of the server-authoritative bot record. The result is **non-renewable** and carries **no bot name**.
3. **Issue for an application** exchanges that impersonated certificate for an application certificate, which embeds the target application in a routing extension.

The design holds because of what each hop removes. A leaked application certificate cannot be escalated back to the bot, because the impersonated certificate it came from has no bot name and cannot re-impersonate. A leaked bot certificate can only obtain roles the operator pre-authorized in the bot record, because the subset check is made against server-side state rather than against the request.

The roles a bot may assume are therefore an operator decision recorded at join time, not something the workload can widen later.

## Theft-lock

Each join produces a per-instance marker in the certificate. If the same bot identity is seen operating from two instances, that is a detectable condition rather than an invisible one, and the identity can be locked.

This matters because machine credentials are copied more often than they are stolen outright. A renewal counter in the certificate makes a cloned credential diverge from the legitimate one as soon as either renews.

## Local forwarding for agnostic services

A connector can bind a local plain-TCP listener for an application and bridge each connection into the cluster, presenting the application certificate it already holds.

The service in front of the connector then reaches a relay-hosted upstream with no TLS or proxy awareness of its own. It connects to a local port. The connector owns the authenticated tunnel, always verifies the proxy certificate against the cluster authority, and reloads credentials per connection so renewals are picked up without a restart.

This is the same bridged path a user's client takes. The difference is only who drives it.

## Identity is not account linking

A principal is derived from the connector, the issuer and the verified subject. Email equality never links accounts, and a claim that was not released by the provider is simply absent rather than defaulted.

Two consequences follow. A different connector is a different namespace, so the same person arriving through two connectors is two principals. And a role whose selector reads a trait the provider did not release grants nothing, because a missing trait does not match a non-literal selector.

## Where to go next

- [Joining](joining.md) covers how each actor obtains its first credential.
- [Certificates and trust](certificates-and-trust.md) covers what the certificate carries.
- [Roles and labels](roles-and-labels.md) covers what an identity's roles grant.
- [Workload Identity](../workload-identity/index.md) covers machine identities in operational detail.
