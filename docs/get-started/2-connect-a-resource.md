<!-- doc: guide -->
# Step 2: Connect a resource

Put one private service behind Pathwarden by deploying a relay beside it and enrolling that relay with a scoped join token.

This follows [Deploy a cluster](1-deploy-a-cluster.md). You need a working cluster and an administrator credential before starting.

## How it works

A relay runs in a network that can already reach the service you want to expose. It opens a mutually authenticated reverse tunnel outward to the cluster, so the network holding the service needs no inbound rule and the service needs no public listener.

The relay registers a named application mapped to an upstream address. When an authorized caller asks for that application, the cluster brokers the connection down the tunnel the relay already holds.

Enrolling the relay authorizes **the relay**, not the callers that use it. A relay with a registered application is reachable only by identities whose role grants that application, which is what [Manage access](3-manage-access.md) sets up. Until then, nothing but an administrator can reach it.

The join token is single-purpose and scoped. It lets one relay enrol once; it is not a credential for callers, and it is not the cluster's authority secret.

## Prerequisites

- A cluster from [Deploy a cluster](1-deploy-a-cluster.md), and an administrator credential with `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY` and `PATHWARDCTL_TRUST` set.
- The exported cluster certificate authority, as `native-ca.pem`.
- An upstream service the relay's network can reach, with its host and port. Use something innocuous you control for a first run.
- `kubectl`, `helm` and `jq`, and permission to create a namespace.

Do not reuse the server's authority Secret for the relay, and do not give the relay an administrator role.

## Step 1 Prepare the relay configuration

Copy the two example files from the workload chart and edit the copies:

```sh
cp deploy/helm/pathwarden-kube-agent/examples/relay-configmap.yaml relay-configmap.yaml
cp deploy/helm/pathwarden-kube-agent/examples/pathwarden-values.yaml agent-values.yaml
```

In `relay-configmap.yaml`, set `pathwarden.proxy_server` to the cluster's advertised `host:port`, `proxy_sni` to its DNS name, and the application URIs to addresses reachable **from the relay's network**, not from your workstation. In `agent-values.yaml`, set `proxyAddr` to the same `host:port`.

For a published chart, leave `image.ref` out so the packaged digest is used. For a source build, set it to the relay image from the same revision as the server.

## Step 2 Create the namespace and the trust material

The relay verifies the cluster against the same authority you exported, distributed as an immutable ConfigMap:

```sh
kubectl create namespace workload
kubectl -n workload create -f relay-configmap.yaml
```

Then publish the authority the relay will pin:

```sh
kubectl -n workload create cm pathwarden-cluster-ca-v1 --from-file=ca.pem=native-ca.pem --dry-run=client -o json | jq '.immutable=true' | kubectl -n workload create -f -
```

## Step 3 Mint a scoped join token

Read back the exact configuration the relay will run with, and enrol it:

```sh
kubectl -n workload get cm app-agent-relay-v1 -o json | jq -ejr '.data["relay.yaml"]' > relay.yaml
pathwardctl relay create --config relay.yaml --role node,app > relay-create.json
```

Use the same reviewed file for both the enrolment and the running relay. Enrolling one configuration and running a different one means the registered applications are not the ones you reviewed.

Store the token as a Secret and remove the local copy:

```sh
jq -ejr '.token | strings | select(length > 0)' relay-create.json > relay-token
kubectl -n workload create secret generic app-agent-token --from-file=token=relay-token
rm relay-token relay-create.json
```

Keep the token out of values files, shell history and Git.

## Step 4 Install the relay

Render the manifest and read it before installing:

```sh
helm template app-agent deploy/helm/pathwarden-kube-agent -n workload -f agent-values.yaml > agent.yaml
helm install app-agent deploy/helm/pathwarden-kube-agent -n workload -f agent-values.yaml --wait
```

Confirm the manifest references the immutable ConfigMap, the token Secret, the authority ConfigMap and a private identity volume, and that it contains no secret values of its own.

## Verify

A Ready pod does not prove the relay enrolled, and an issued certificate does not prove a caller is authorized. Check the registration, then check the access decision.

```sh
pathwardctl relay ls
```

The relay appears with the application names and upstream addresses from the configuration you reviewed. If the names differ, the running configuration is not the enrolled one.

### Allowed

With an administrator credential, request the registered application and look for a response that could only have come from the upstream service — a known response body, header or banner. A connection that opens and then closes proves nothing.

### Denied

Register a second application in the same relay, reachable from the relay's network, and request it with an identity whose role does not grant it. The request is refused.

This pair matters because both applications are served by the same enrolled relay over the same tunnel. The difference in outcome can only come from the access decision, which is what you are testing. [Manage access](3-manage-access.md) builds the role that makes this check meaningful for a non-administrator.

## Roll back

Remove the release and the material it used, then remove the registration:

```sh
helm uninstall app-agent -n workload
kubectl delete namespace workload
```

Removing the namespace deletes the relay's private identity volume, so the relay cannot rejoin with its old identity. Mint a new token to enrol it again. The join token is single-use, so the original token is not reusable even if you still hold it.

## Troubleshooting

**The relay pod runs but never appears in `relay ls`.** The tunnel is not establishing. Check that `proxy_server` and `proxy_sni` match the cluster's advertised address and DNS name, and that the authority ConfigMap holds the same certificate authority the cluster is currently using.

**Enrolment fails with an invalid token.** Join tokens are single-use. If the pod restarted and retried after a successful enrolment, mint a new token; the identity volume should already hold its credential.

**The registered application exists but connections fail.** The application URI must be reachable from the relay's network. Check it from inside the relay's namespace rather than from your workstation.

**The relay registers more applications than you expected.** The enrolled configuration is the one in the ConfigMap, not the one in your working directory. Read it back with the `kubectl get cm` command in step 3 and compare.

## Next steps

- [Manage access](3-manage-access.md) writes the role that lets a non-administrator reach this application.
- [Availability](../installation/operations/availability.md) covers what happens to this path when a pod is lost.
