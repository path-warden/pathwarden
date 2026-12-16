<!-- doc: guide -->
# Access Kubernetes

Run a local bridge that gives `kubectl` access to a cluster through Pathwarden.

## How it works

`pathward kube` runs a loopback proxy on your workstation and writes a kubeconfig pointing at it. `kubectl` talks to that local bridge, and the bridge carries your authenticated identity into the cluster.

The kubeconfig is **not a reusable cluster credential**. It points at a local HTTP listener that only works while the bridge process is running. Stopping the process breaks subsequent requests, which is the intended behaviour and worth confirming.

Identity and groups come from different places, and this is the detail that matters most:

- **The user** comes from your authenticated identity.
- **The groups** come from the server's role-to-group map.

Neither comes from caller-supplied headers, and neither can be set by the client. Impersonation headers cannot substitute for them. Authorization at the upstream is then the API server's own RBAC, applied to that user and those groups.

## Prerequisites

- A current login, from [Log in](log-in.md), with `$P` and `$CLUSTER` set.
- A configured Kubernetes access listener. An **application relay is not one**: installing the agent chart in a Kubernetes cluster enrols an application relay and grants no API access.
- `kubectl` on your path.
- A workstation you are willing to isolate, since the bridge binds a local port.

## Step 1 Start the bridge

Leave this running in its own terminal:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" kube --listen 127.0.0.1:8443
```

Bind loopback only. A bridge bound more widely is an unauthenticated entry point into the cluster for anything that can reach that address.

By default this obtains finite credentials for the co-located listener. Adding `--proxy` with `--proxy-sni` selects a configured remote relay instead.

## Step 2 Point kubectl at the bridge

In a second terminal, with the same home directory and cluster:

```sh
export KUBECONFIG="$HOME/.pathward/keys/$CLUSTER/kubeconfig"
kubectl auth whoami
```

`kubectl auth whoami` reports the user and groups the API server actually sees. Check them against what you expect rather than assuming the mapping is right.

## Step 3 Restart after expiry

Credentials are finite. When they expire, stop the bridge and start it again with a current login. The bridge does not renew indefinitely.

## Verify

Assert both the identity and the boundaries at the upstream. An empty result is not a denial.

### Allowed

```sh
kubectl get pods -n allowed
```

The command returns results, and `kubectl auth whoami` showed the expected user and mapped groups. Both halves matter: a request that succeeds under unexpected groups is a policy problem even though it worked.

### Denied

```sh
kubectl get pods -n outside-policy
```

This must return **Forbidden**, not an empty list. An empty list means the namespace exists and you were allowed to look; Forbidden means the upstream refused you.

Check the other denials too, under the upstream's own RBAC: a denied verb, a denied namespace, and denied `exec` and `port-forward`. Confirm that supplying impersonation headers does not change the user or groups.

Then stop the bridge process and confirm subsequent requests fail. If they keep working, something other than the bridge is serving them.

## Troubleshooting

**`kubectl` cannot reach the server.** The bridge is not running, or `KUBECONFIG` points elsewhere. The kubeconfig only works while the process is up.

**You are the wrong user, or in unexpected groups.** Groups come from the server's role-to-group map, not from your request. Ask your operator to check the mapping; you cannot change it client-side.

**An outside-policy namespace returns an empty list rather than Forbidden.** That is a weaker result than it looks. Confirm with a verb you should not hold, and check the upstream RBAC actually denies you.

**`exec` or `port-forward` works when you expected refusal.** Those are separate verbs in the upstream's RBAC. Being denied `get` in a namespace does not imply being denied `exec`.

**Access worked yesterday and fails today.** The credentials are finite. Log in again and restart the bridge.

**The agent chart is installed but there is no API access.** That chart enrols an application relay. Kubernetes access is a separate capability with its own listener and enrolment.

## Next steps

- [Access applications](access-applications.md) and [Access SSH](access-ssh.md).
- [Configuration mapping](../reference/teleport-compatibility/configuration-mapping.md) — the protocol boundaries.
- [Troubleshooting](troubleshooting.md).
