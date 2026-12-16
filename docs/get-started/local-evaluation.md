<!-- doc: guide -->
# Local evaluation

Run the whole Pathwarden control plane as a single binary on one machine, bootstrap the first administrator, and issue an operator credential. No Kubernetes, no Helm and no identity provider.

This is for evaluation only. Development mode keeps everything in memory and generates a throwaway certificate authority, so nothing it creates survives a restart. Use [Deploy a cluster](1-deploy-a-cluster.md) for anything you intend to keep.

## How it works

`pathward-server --dev` starts Auth and Proxy with an in-memory backend, an ephemeral encryption key and certificate authority, and trusted clusters disabled. Because the backend is in memory, the roles, identities and audit events you create exist only for the lifetime of the process.

The server still issues real short-lived certificates and still evaluates roles deny-by-default. What you lose in development mode is durability and the sealed-at-rest key material, not the access-control behaviour you are evaluating.

`pathwardctl` reaches the server over the same mutually authenticated TLS ingress a production operator would use, so the credential you issue below is the same kind of credential you would hold against a real cluster.

## Prerequisites

- A release binary or a source build of `pathward-server`, `pathward` and `pathwardctl` from one revision. [Build prerequisites](../installation/index.md#build-prerequisites) lists what a source build needs.
- A free TCP port for the server to listen on.
- `openssl` and `jq` on the path.

All three binaries must come from the same revision. A client built from a different revision may not support the private signature algorithm the server uses.

## Step 1 Start the server in development mode

Run the server in its own terminal and leave it running:

```sh
pathward-server --dev
```

It prints the address it is listening on and the bootstrap material for the first administrator. Development mode is the only mode that prints an administrator password; a production server never does.

Development mode cannot be combined with `--pathways-qualify`. Setting `PATHWARD_DEV=true` has the same effect as the flag.

## Step 2 Export the certificate authority

The clients need the development certificate authority to verify the server. Export it in a second terminal:

```sh
pathward-server --print-public-ca > native-ca.pem
openssl x509 -in native-ca.pem -noout -fingerprint -sha256
```

`--print-public-ca` reads the file named by `PATHWARD_PUBLIC_CA_FILE` and exits before loading any other configuration.

On a real cluster you would compare that fingerprint against one you obtained through an administrative channel you already trust. On a single evaluation machine there is no separate channel, which is one of the reasons this setup is not a security evaluation of your deployment.

## Step 3 Log in as the first administrator

Sign in with the local connector, using the password the server printed in step 1:

```sh
pathward --proxy-addr 127.0.0.1:443 --cluster pathwarden login --browser --auth local --ca native-ca.pem
pathward --proxy-addr 127.0.0.1:443 --cluster pathwarden whoami
```

`login` writes a certificate, a private key and a signed trust document into the client profile directory. `whoami` reads that local certificate without contacting the server, so a successful `whoami` proves the files were written, not that the server accepts them.

## Step 4 Issue an operator credential

Point `pathwardctl` at the profile the login created:

```sh
export PATHWARDCTL_PROXY_ADDR=127.0.0.1:443
export PATHWARDCTL_CERT="$HOME/.pathward/keys/pathwarden/tls-cert.pem"
export PATHWARDCTL_KEY="$HOME/.pathward/keys/pathwarden/tls-key.pem"
```

Then set the trust document, which `pathwardctl` needs for every command:

```sh
export PATHWARDCTL_TRUST="$HOME/.pathward/keys/pathwarden/trust.json"
```

Each of these has an equivalent flag (`--proxy-addr`, `--cert`, `--key`, `--trust`) if you would rather not set environment variables.

## Verify

A protected operation proves the server accepted the credential, and a missing credential proves it is actually being checked.

### Allowed

List the roles. This is a protected operation, so it only succeeds if the server accepted the certificate:

```sh
pathwardctl role ls
```

The command returns the role list. An empty list is a valid result on a fresh server and still proves the request was authorized.

### Denied

Ask for the same thing with no credential. Clear the certificate and key, and the server refuses:

```sh
env -u PATHWARDCTL_CERT -u PATHWARDCTL_KEY pathwardctl role ls
```

The command fails rather than returning an empty list. A failure here is the correct result: it shows `role ls` succeeded in the allowed case because of the credential, not because the endpoint is unauthenticated.

## Roll back

Stop the server process. Development mode holds everything in memory, so stopping it discards the backend, the certificate authority and every identity, role and audit event created during the session.

Remove the client profile and the exported authority if you want the machine left as it was:

```sh
rm -rf "$HOME/.pathward/keys/pathwarden" native-ca.pem
```

## Troubleshooting

**The server exits immediately.** Check whether another process already holds the listening port, and whether `PATHWARD_DEV` is set to something other than `true` in the environment.

**`--print-public-ca` fails.** It requires `PATHWARD_PUBLIC_CA_FILE` to name a file containing certificates only. It fails when the variable is unset or the file holds anything else, such as a private key.

**`login` cannot verify the server.** Confirm `--ca` points at the file exported in step 2 and that the server has not been restarted since. A restart in development mode generates a new certificate authority, which invalidates both the exported file and any credential issued before it.

**`role ls` fails with a credential.** The most common cause is a stale profile from an earlier server run. Log in again to replace the certificate, key and trust document together; mixing files from different runs does not work.

**A client rejects the server's certificate outright.** Check that the client and server come from the same revision. A client that supports TLS 1.3 but not the private signature algorithm will fail at this point.

## Next steps

- [Deploy a cluster](1-deploy-a-cluster.md) installs a durable standalone cluster with sealed keys and persistent storage.
- [How it works](../introduction/how-it-works.md) explains the components you just ran.
- [Roles](../zero-trust-access/access-controls/rbac.md) covers writing access policy, which is the part development mode reproduces faithfully.
