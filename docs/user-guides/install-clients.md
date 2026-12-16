<!-- doc: guide -->
# Install clients

Put `pathward` on a workstation, point it at a cluster, and give it the authority it needs to verify that cluster.

## How it works

`pathward` is the end-user client. It logs you in, stores a short-lived certificate locally, and requests credentials for applications, SSH hosts and Kubernetes targets.

Before it can do any of that it needs to know which certificate authority to trust. That material is obtained **out of band** and its fingerprint confirmed through a channel you already trust. Reading a fingerprint from the connection you are about to establish proves nothing, because an interposed party would simply present its own.

Credentials live under `$HOME/.pathward/keys/<cluster>/`, holding `tls-cert.pem`, `tls-key.pem` and `trust.json`. Those three belong together: mixing files from different logins does not work.

Browser access and client access verify different things. A browser verifies an ordinary web certificate for the cluster's DNS name. `pathward` verifies the cluster's own authority. Neither says anything about the other.

## Prerequisites

- A release binary or source build of `pathward` from the same revision as the cluster. The private PKI uses ML-DSA-87, and a client that supports TLS 1.3 but not that algorithm fails at the handshake.
- The cluster's advertised address, as `host:port`.
- The cluster name, which selects the key directory.
- The cluster's public certificate authority, obtained out of band from your operator.

Ask your operator for the authority file and its SHA-256 fingerprint through separate channels, or at least confirm the fingerprint verbally. If you were sent both in the same message, you have confirmed nothing.

## Step 1 Install the binary

[Install binaries](../installation/install-binaries.md) covers downloading a signed release or building from source. Confirm the binary on your path is the one you intend:

```sh
command -v pathward
```

## Step 2 Place the cluster authority

Save the authority file somewhere stable and readable only by you, then confirm its fingerprint matches the one you were given independently:

```sh
openssl x509 -in /etc/pathwarden/native-ca.pem -noout -fingerprint -sha256
```

Stop if it does not match. A mismatch is the one signal you get that something is wrong, and continuing past it defeats the whole arrangement.

## Step 3 Set the connection details

Keep the address, cluster name and authority path in your environment so the commands that follow stay readable:

```sh
export P=access.example.test:443
export CLUSTER=pathwarden
export CA=/etc/pathwarden/native-ca.pem
```

Every one of these has a flag equivalent: `--proxy-addr`, `--cluster` and `--ca`.

## Step 4 Keep profiles separate

The key directory is per cluster, selected by `--cluster`. If you hold two identities on the same cluster — an ordinary account and a recovery administrator, say — give them **separate OS home directories**. Do not invent a second cluster name to separate them, because the cluster name is part of how credentials are matched.

## Verify

<!-- verify: no-access-grant -->

Confirm the client runs and can read its own configuration, which needs no cluster:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" whoami
```

Before any login this reports that no credential is stored, which is the correct result. It confirms the binary runs and is looking in the right key directory.

`whoami` reads a local certificate and does not contact the server, so it is never evidence of an access decision. Proving access comes next, in [Log in](log-in.md).

## Troubleshooting

**The client rejects the server's certificate immediately.** It does not support the private signature algorithm. Reinstall it from the same revision as the cluster.

**The fingerprint does not match.** Do not proceed. Get the authority material again through a different channel and confirm with your operator.

**`whoami` looks in the wrong place.** `--cluster` selects the key directory. Check you are passing the cluster name the operator gave you, not a label of your own.

**Permissions errors on the key directory.** `$HOME/.pathward/keys/<cluster>/` must be private to you. Fix the mode rather than loosening it.

## Next steps

- [Log in](log-in.md) — obtain a credential and prove it works.
- [Access applications](access-applications.md), [Access SSH](access-ssh.md), [Access Kubernetes](access-kubernetes.md) — the per-resource guides.
- [Troubleshooting](troubleshooting.md) — symptoms and causes across the clients.
