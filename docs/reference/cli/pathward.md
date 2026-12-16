<!-- doc: reference -->
# pathward command reference

Generated from the command-line parser by `DOCS_BLESS=1 cargo test -p pathward cli_reference_is_current`; do not edit by hand.

Every command also accepts `-h` and `--help`, which print the same usage that this page shows.

## pathward

pathwarden end-user CLI

```text
Usage: pathward [OPTIONS] <COMMAND>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--proxy-addr` | `PROXY_ADDR` | no | `127.0.0.1:443` | `PATHWARD_PROXY_ADDR` | Proxy address (host:port) — the mTLS ingress the CLI reaches the cluster through |
| `--cluster` | `CLUSTER` | no | `pathwarden` | `PATHWARD_CLUSTER` | Cluster name (selects the key directory) |
| `--operation-id` | `OPERATION_ID` | no | - | - | Reuse a prior issuance attempt after an ambiguous response |

| Subcommand | Description |
|---|---|
| `login` | Obtain a certificate with a join token and store it locally |
| `logout` | Remove the local credential profile. This does not revoke already-issued credentials |
| `profile` | Manage local credential profiles |
| `whoami` | Print the identity from the stored certificate |
| `app` | Request an application JWT using the stored certificate |
| `ssh` | Obtain an SSH certificate for `user@node` and store it for use with `ssh -i` |
| `kube` | Run a finite-trust loopback Kubernetes proxy and write its kubeconfig. The default targets the co-located listener; --proxy selects a remote kube relay |
| `cluster` | Obtain a certificate to access a resource in a trusted leaf cluster (cross-cluster) |
| `pathway` | Manage ephemeral Pathways (create/list/get/delete) |

## pathward login

Obtain a certificate with a join token and store it locally

```text
Usage: pathward login [OPTIONS] --ca <CA>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--token` | `TOKEN` | no | `""` | - | - |
| `--node-name` | `NODE_NAME` | no | `cli` | - | - |
| `--ca` | `CA` | yes | - | `PATHWARD_ROOT_CA` | Root CA PEM file used to verify the proxy before enrollment |
| `--browser` | - | no | - | - | Use the browser SSO login flow (poll a login token) instead of a join token |
| `--auth` | `AUTH` | no | - | - | Require this connector (or `local` recovery). Takes precedence over an identifier hint |
| `--identifier` | `IDENTIFIER` | no | - | - | Route the browser login using an email/domain identifier hint |
| `--cli-return-uri` | `CLI_RETURN_URI` | no | - | - | Registered HTTPS destination for a credential-free success redirect |

Also accepts the global options of `pathward`.

## pathward logout

Remove the local credential profile. This does not revoke already-issued credentials

```text
Usage: pathward logout [OPTIONS]
```

Also accepts the global options of `pathward`.

## pathward profile

Manage local credential profiles

```text
Usage: pathward profile [OPTIONS] <COMMAND>
```

Also accepts the global options of `pathward`.

| Subcommand | Description |
|---|---|
| `cleanup` | Remove certificates, keys, trust, and pending local operation state |

## pathward profile cleanup

Remove certificates, keys, trust, and pending local operation state

```text
Usage: pathward profile cleanup [OPTIONS]
```

Also accepts the global options of `pathward`.

## pathward whoami

Print the identity from the stored certificate

```text
Usage: pathward whoami [OPTIONS]
```

Also accepts the global options of `pathward`.

## pathward app

Request an application JWT using the stored certificate

```text
Usage: pathward app [OPTIONS] --name <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |

Also accepts the global options of `pathward`.

## pathward ssh

Obtain an SSH certificate for `user@node` and store it for use with `ssh -i`

```text
Usage: pathward ssh [OPTIONS] <USER@NODE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<USER@NODE>` | - | yes | - | - | - |

Also accepts the global options of `pathward`.

## pathward kube

Run a finite-trust loopback Kubernetes proxy and write its kubeconfig. The default targets the co-located listener; --proxy selects a remote kube relay

```text
Usage: pathward kube [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--proxy` | - | no | - | - | Select a remote kube relay through the single proxy port |
| `--listen` | `LISTEN` | no | `127.0.0.1:8443` | - | Loopback address the local kube proxy listens on |
| `--proxy-sni` | `PROXY_SNI` | no | `localhost` | - | SNI to present to the proxy for the tunnel (must match its server cert; with `--proxy`) |

Also accepts the global options of `pathward`.

## pathward cluster

Obtain a certificate to access a resource in a trusted leaf cluster (cross-cluster)

```text
Usage: pathward cluster [OPTIONS] --cluster <CLUSTER> --app <APP>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--cluster` | `CLUSTER` | yes | - | - | Target leaf cluster name |
| `--app` | `APP` | yes | - | - | Exact target application on the leaf |
| `--target-port` | `TARGET_PORT` | no | `0` | - | Enrolled target port for a multi-port leaf application |

Also accepts the global options of `pathward`.

## pathward pathway

Manage ephemeral Pathways (create/list/get/delete)

```text
Usage: pathward pathway [OPTIONS] <COMMAND>
```

Also accepts the global options of `pathward`.

| Subcommand | Description |
|---|---|
| `create` | Create a Pathway and wait until it is Ready |
| `list` | List your Pathways |
| `get` | - |
| `delete` | - |
| `ssh` | Open an interactive protected SSH session to the selected Pathway |

## pathward pathway create

Create a Pathway and wait until it is Ready

```text
Usage: pathward pathway create [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--backend` | `BACKEND` | no | `mock` | - | - |
| `--image` | `IMAGE` | no | `demo` | - | OCI image reference (used for OCI-image backends like the mock/Kata) |
| `--vcpus` | `VCPUS` | no | `1` | - | - |
| `--mem-mib` | `MEM_MIB` | no | `256` | - | - |
| `--disk-mib` | `DISK_MIB` | no | `512` | - | - |
| `--network` | `NETWORK` | no | `in_memory` | - | Network mode: in_memory \| tap \| vsock \| user_mode |
| `--egress` | `EGRESS` | no | `unrestricted` | - | Egress mode: unrestricted \| restricted |
| `--ttl-secs` | `TTL_SECS` | no | `600` | - | - |

Also accepts the global options of `pathward`.

## pathward pathway list

List your Pathways

```text
Usage: pathward pathway list [OPTIONS]
```

Also accepts the global options of `pathward`.

## pathward pathway get

```text
Usage: pathward pathway get [OPTIONS] <ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<ID>` | - | yes | - | - | - |
| `--headless` | - | no | - | - | Require one-time native approval before reading this Pathway |

Also accepts the global options of `pathward`.

## pathward pathway delete

```text
Usage: pathward pathway delete [OPTIONS] <ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<ID>` | - | yes | - | - | - |

Also accepts the global options of `pathward`.

## pathward pathway ssh

Open an interactive protected SSH session to the selected Pathway

```text
Usage: pathward pathway ssh [OPTIONS] --route-cert <ROUTE_CERT> --route-key <ROUTE_KEY> <ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<ID>` | - | yes | - | - | - |
| `--login` | `LOGIN` | no | `root` | - | - |
| `--exec` | `EXEC` | no | - | - | Execute exactly one command instead of opening a shell |
| `--route-cert` | `ROUTE_CERT` | yes | - | `PATHWARD_PATHWAY_CERT` | Operator-issued routed TLS certificate (must route to pathway/&lt;ID&gt;) |
| `--route-key` | `ROUTE_KEY` | yes | - | `PATHWARD_PATHWAY_KEY` | Private key corresponding to --route-cert |

Also accepts the global options of `pathward`.

