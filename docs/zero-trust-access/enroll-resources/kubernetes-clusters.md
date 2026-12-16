<!-- doc: guide capability -->
# Enrol Kubernetes clusters

> **Status:** Available · [Evidence](../../../services/kube/)

Make a Kubernetes API server reachable through Pathwarden, with the cluster mapping identities to the groups the API server authorizes.

## How it works

Pathwarden proxies the Kubernetes API. A client runs a local bridge that carries its authenticated identity into the cluster, and the cluster presents that identity to the API server.

Two values reach the API server and they come from different places:

- **The user** comes from the authenticated identity.
- **The groups** come from the **server-side role-to-group map**.

Neither comes from the request. Caller-supplied impersonation headers cannot set or replace them, and a client cannot name arbitrary Kubernetes users for itself. That is the property that makes this safe to expose.

Authorization then happens twice. Pathwarden decides whether the identity may reach this cluster at all; the API server applies its **own** RBAC to the user and groups it was given. Pathwarden does not replace the upstream's RBAC, so a group that maps to nothing upstream grants nothing.

> [!IMPORTANT]
> The application relay chart does **not** provide Kubernetes API access. Installing it in a Kubernetes cluster enrols an application relay in that cluster. Kubernetes access is a separate capability with its own listener and enrolment, and the two are frequently confused.

## Prerequisites

- A cluster, and a configured Kubernetes access listener — not an application relay.
- The upstream API server reachable from that listener, with its own TLS trust.
- Upstream RBAC that grants something to the groups you intend to map, and refuses the rest.
- An administrator credential with the four `PATHWARDCTL_*` values set.
- A namespace the test identity should reach, and one it should not.

## Step 1 Configure the access listener

Provision the Kubernetes access path and give it the upstream's TLS trust. The upstream's own certificate is verified; Pathwarden does not bypass it.

## Step 2 Map roles to upstream groups

Configure the server-side role-to-group map, so a Pathwarden role becomes the groups the API server will authorize. Keep the mapping finite and explicit: name the groups rather than deriving them from caller-supplied claims.

A role may also narrow which clusters are reachable, using the identity's cluster trait. A role whose selector reads a trait the connector does not release matches nothing.

## Step 3 Grant Kubernetes in a role

```sh
pathwardctl role create --file role.json
```

Grant the verbs the identity needs and no more. Remember the upstream applies its own RBAC afterwards, so an over-broad Pathwarden grant may still be refused upstream — and an over-broad **upstream** grant is not constrained by Pathwarden.

## Step 4 Confirm upstream RBAC refuses what it should

Check the upstream's own bindings for the mapped groups. Pathwarden controls who reaches the API server and as whom; everything after that is the API server's decision.

## Verify

Assert the identity **and** the boundaries at the upstream. An empty list is not a denial.

### Allowed

With the bridge running, confirm who the API server thinks you are, then do something permitted:

```sh
kubectl auth whoami
```

Check the user and groups are the ones you mapped. A request that succeeds under unexpected groups is a policy problem even though it worked.

```sh
kubectl get pods -n allowed
```

### Denied

```sh
kubectl get pods -n outside-policy
```

This must return **Forbidden**, not an empty list. An empty list means the namespace exists and you were permitted to look.

Then confirm the rest of the surface under the upstream's own RBAC: a denied verb, denied `exec`, and denied `port-forward`. Confirm that supplying impersonation headers does not change the user or groups. Finally, stop the bridge and confirm subsequent requests fail.

## Roll back

Remove the Kubernetes grant from the role, or remove the role. Removing the role-to-group mapping is the broader step and affects every identity using it.

```sh
pathwardctl role rm kube-reader
```

Credentials already issued remain valid until expiry; apply a lock to end them now. Removing upstream RoleBindings is the independent control and takes effect regardless of Pathwarden.

## Troubleshooting

**The agent chart is installed but there is no API access.** That chart enrols an application relay. Enrol Kubernetes access separately.

**Unexpected groups at the upstream.** Groups come from the server-side map, not the request. Check the mapping.

**Forbidden where access was expected.** The upstream's RBAC refused the mapped groups. Check the upstream bindings; Pathwarden granting the cluster does not grant anything inside it.

**An empty list rather than Forbidden.** A weaker result than it looks. Confirm with a verb the identity should not hold.

**`exec` succeeds though `get` is denied.** Those are separate verbs upstream. Being denied one does not imply the other.

**Access stops working mid-session.** The bridge holds finite credentials. Log in again and restart it.

## Next steps

- [Access Kubernetes](../../user-guides/access-kubernetes.md) — the client-side guide.
- [Configuration mapping](../../reference/teleport-compatibility/configuration-mapping.md) — protocol and agent boundaries.
- [Roles](../access-controls/rbac.md) — writing the grant.
