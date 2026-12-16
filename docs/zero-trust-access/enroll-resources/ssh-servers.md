<!-- doc: guide capability -->
# Enrol SSH servers

> **Status:** Available · [Evidence](../../../services/ssh/)

Make an SSH host reachable with short-lived certificates instead of distributed keys.

## How it works

Pathwarden issues SSH user certificates signed by the cluster's SSH authority, carrying the principals an identity is permitted to use and a validity window. The host validates them against that authority.

This is a **different authority** from the TLS one used for everything else. A host trusts the SSH authority for user certificates; a client trusts a host key or host authority for the host. Neither relationship is established by the TLS material.

An application relay is **not** an SSH server. Enrolling SSH access means provisioning a real SSH access listener with real OS accounts, which is separate work from registering an application.

Access is granted in two stages that are easy to confuse. The cluster decides which principals a certificate names; the host decides whether that principal may log in. A certificate naming `ubuntu` is not permission to be `ubuntu` on a host whose policy forbids it.

## Prerequisites

- A cluster and a destination SSH access listener, on its configured port — often not 22.
- Real non-root OS accounts, and an explicit login policy on the host.
- The host configured to trust the cluster's SSH user authority.
- The host public key or host authority, to distribute to clients out of band.
- An administrator credential with the four `PATHWARDCTL_*` values set.
- A second host, or a principal, outside the test identity's policy.

Do not use an application relay as an SSH server, and do not grant control-plane pods SSH execution privileges.

## Step 1 Provision the host and its accounts

Create the non-root OS accounts that identities will log in as, and configure the host to accept user certificates from the cluster's SSH authority. Set an explicit list of permitted logins; an open policy makes the certificate's principals the only control.

## Step 2 Grant SSH in a role

Grant SSH on the host, narrowed by labels, and set the OS logins the identity may use. The `logins` trait is checked by the SSH login path specifically; it is not an arbitrary label.

```sh
pathwardctl role create --file role.json
```

A role may also require a fresh multi-factor check before issuing. See [MFA and WebAuthn](../access-controls/mfa-and-webauthn.md).

## Step 3 Distribute host trust to clients

Give clients the host public key or host authority through a channel you already trust, to be written into a `known_hosts` file bound to the exact host **and port**.

Without this, clients either disable host checking — which gives away the guarantee — or trust whatever answers on the address.

## Step 4 Confirm the grant

```sh
pathwardctl role ls
```

Check that the role grants SSH on the intended labels with the intended logins, and nothing wider.

## Verify

Check which OS user you actually became, on which host, and that the boundaries refuse.

### Allowed

As the granted identity, request a certificate and connect, printing both the user and the host:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" ssh "ubuntu@$NODE"
```

Then run OpenSSH with the issued certificate and confirm it returns `ubuntu` and the intended hostname. Both outputs matter: the user confirms which principal was accepted, the hostname confirms you reached the host you meant.

[Access SSH hosts](../../user-guides/access-ssh.md) has the full OpenSSH invocation.

### Denied

Each of these must fail to open a session:

- the same command against a **host outside policy**;
- **`root@`** the permitted host, when root is not an approved login;
- an **expired** certificate;
- an **independently issued** SSH certificate not minted by this cluster.

Also confirm `sftp` is refused. The SSH service rejects the `sftp` subsystem, so neither `sftp` nor `scp` is qualified by a working interactive shell.

## Roll back

Remove the SSH grant from the role, or remove the role:

```sh
pathwardctl role rm infrastructure-operator
```

That stops future issuance. Certificates already issued remain valid until they expire; apply a lock to end live sessions now. Removing the host's trust in the cluster authority is the stronger step and affects every identity at once.

## Troubleshooting

**The certificate is issued but the host refuses.** Expected when the principal is not permitted there. The cluster grants principals; the host decides.

**The client lands as an unexpected user.** OpenSSH offered another identity. `IdentitiesOnly=yes` with an explicit `-i` and `CertificateFile` prevents it.

**Host key verification fails.** The `known_hosts` entry does not match or is bound to a different port. Re-obtain the host key out of band rather than disabling the check.

**Connection refused on 22.** The listener is on its configured port. Use `-p`.

**A role requiring multi-factor always denies.** The marker is bound to the certificate at issuance. Re-authenticate with the step-up rather than editing the role.

**A protected Pathway behaves differently.** A direct port with ordinary OpenSSH and a [Pathway](pathways.md) with its own action approval are distinct workflows.

## Next steps

- [Access SSH hosts](../../user-guides/access-ssh.md) — the client-side guide.
- [Session recording](../audit-and-recording/session-recording.md) — capturing SSH sessions.
- [Locks](../access-controls/locks.md) — ending a live session.
