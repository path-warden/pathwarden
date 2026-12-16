<!-- doc: guide -->
# Access SSH hosts

Obtain an SSH certificate and use it with ordinary OpenSSH to reach a host.

## How it works

This is a two-command workflow, and understanding why matters for reading the results.

`pathward ssh` requests **principals** — an SSH certificate naming the OS logins you are permitted to use. It does not open a session, and it does not bind the certificate to a node. The hostname in the command it prints is a convenience, not an authorization decision.

OpenSSH then does the actual connection, using the certificate and key from your profile. The access decision is enforced at the host, which validates the certificate against the SSH authority.

Two trust relationships are involved and they are separate:

- **Your certificate** is verified by the host against the cluster's SSH authority.
- **The host's identity** is verified by you, against a host key or host authority you obtained out of band.

The second is the one people skip. It is distinct from the native TLS authority used for everything else, and it belongs in a `known_hosts` file bound to the exact host **and port**.

## Prerequisites

- A current login, from [Log in](log-in.md), with `$P`, `$CLUSTER` and `$CA` set.
- A destination SSH listener, a real non-root OS account, and an explicit login policy. An application relay is **not** an SSH server.
- The host public key or SSH host authority, obtained out of band and written into a `known_hosts` file for the exact host and port.
- The configured SSH port, which is not necessarily 22.

Set the host details:

```sh
export NODE=node-a.example.com PORT=3022
export keys="$HOME/.pathward/keys/$CLUSTER"
```

## Step 1 Request the certificate

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" ssh "ubuntu@$NODE"
```

This writes `ssh-key` and `ssh-cert` into your profile. A successful result means you hold a certificate naming your permitted principals; it does not mean the host will accept you.

## Step 2 Connect with OpenSSH

Use the certificate explicitly, with host checking on:

```sh
ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/pathwarden/known_hosts -p "$PORT" -i "$keys/ssh-key" -o CertificateFile="$keys/ssh-cert" "ubuntu@$NODE" 'id -un; hostname'
```

`StrictHostKeyChecking=yes` and an explicit `UserKnownHostsFile` are not optional hardening. Without them you are trusting whatever answers on that address, which is the problem Pathwarden exists to remove.

## Step 3 Re-request after expiry

The SSH certificate is short-lived like every other credential. Request a new one rather than reusing an old file; an expired certificate cannot open a session.

## Verify

Check the identity you actually landed as, and confirm the boundaries hold.

### Allowed

The command in step 2 returns `ubuntu` and the intended hostname:

```sh
ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -p "$PORT" -i "$keys/ssh-key" -o CertificateFile="$keys/ssh-cert" "ubuntu@$NODE" 'id -un; hostname'
```

Both outputs matter. The OS user confirms which principal was accepted, and the hostname confirms you reached the host you meant rather than another one answering on that address.

### Denied

Each of these must fail to open a session:

- The **same command against a node outside your policy**.
- **`root@` the same host**, when root is not among your approved logins.
- The same command with an **expired certificate**.
- An **independently issued SSH certificate**, not minted by this cluster.

Test a stale or foreign host key separately as a preflight. Do not disable host checking to get past it; a failure there is the check working.

`sftp` and `scp` are not qualified by a working shell. The destination SSH service rejects the `sftp` subsystem, so a successful interactive session says nothing about file transfer.

## Troubleshooting

**`pathward ssh` succeeds but OpenSSH is refused.** Expected if your principal is not permitted on that host. The first command grants principals; the host decides. Check which logins your role actually allows.

**Host key verification fails.** Your `known_hosts` entry does not match, or is bound to a different port. Re-obtain the host key out of band rather than disabling the check.

**You land as the wrong OS user.** OpenSSH used a different identity. `IdentitiesOnly=yes` and an explicit `-i` and `CertificateFile` stop your agent's other keys from being offered.

**Connection refused on port 22.** The SSH listener is on its configured port, often not 22. Use `-p`.

**A protected Pathway behaves differently.** A direct port with ordinary OpenSSH and a protected Pathway with its own action approval are distinct workflows. Do not read a result from one as evidence about the other.

## Next steps

- [Access applications](access-applications.md) and [Access Kubernetes](access-kubernetes.md).
- [Roles and labels](../core-concepts/roles-and-labels.md) — how SSH logins are granted.
- [Troubleshooting](troubleshooting.md).
