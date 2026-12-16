<!-- doc: guide -->
# Upgrades

Move a cluster and its agents to a new version, in the order that keeps them able to talk to each other.

The policy behind this procedure — what MAJOR, MINOR and PATCH mean, the supported skew window, and what is enforced — is in [Versioning and skew](../../reference/versioning-and-skew.md). This page is the procedure.

## How it works

Pathwarden advertises a target version per component kind, and agents check their own version against it. Registering a signed artifact and advertising a version are separate actions, so you can stage an artifact before anything moves to it.

Upgrades are gated by major boundary. A target whose MAJOR differs from the current version is refused as an automatic upgrade and reported as requiring manual migration. A target lower than the current version is refused as a downgrade and is never reported as an upgrade.

The constraint that shapes the order is the recorder. Recording writers hold a five-second backend lease while active. A new recovery worker cannot distinguish an old, unleased writer from an abandoned recording, so leased and unleased writers must not run at the same time.

## Prerequisites

- An administrator credential, with `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY` and `PATHWARDCTL_TRUST` set.
- A tested backup, and the escrowed sealing key. See [Backup and restore](backup-and-restore.md).
- The new binaries or images, from one revision, and the chart version that matches them.
- The [skew policy](../../reference/versioning-and-skew.md) read, so you know whether this is a MINOR step or a major migration.

Read the release notes before starting. A MAJOR step is a migration, not an upgrade, and this procedure does not cover it.

## Step 1 Check what is currently advertised

Read the advertised target for each component kind you are moving:

```sh
pathwardctl upgrade get-version --kind relay
```

Then ask whether a given current version would be upgraded, downgraded or refused:

```sh
pathwardctl upgrade check --kind relay --current 0.2.1
```

A refusal naming a major boundary means this is a manual migration. Stop and follow the release notes rather than forcing it.

## Step 2 Register the signed artifact

Register the new artifact before advertising it, so agents never see a target they cannot fetch:

```sh
pathwardctl upgrade register --kind relay --version 0.2.2 --file ./relay
```

Registration records the artifact with a detached signature. An artifact that is not registered is not installable, which is what stops an advertised version from pointing at nothing.

## Step 3 Drain and stop the old writers

**Before upgrading the control plane, drain and stop every old recording writer.** An old writer does not maintain the lease, and a recovery worker cannot tell it apart from an abandoned pre-upgrade recording.

Do not mix leased and unleased writers during rollout, and do not mix them during a rollback either. This is the step that is easy to skip and expensive to skip.

## Step 4 Upgrade the control plane

Upgrade the server to the new chart and image version. Install from the chart version that matches the release, not from the product version or a container tag.

Wait for the server to become Ready and confirm it serves both trust paths before moving the agents. A control plane that is Ready but not reachable on the native path will fail every agent that reconnects.

## Step 5 Advertise the new version to agents

Advertise the target so agents move to it:

```sh
pathwardctl upgrade set-version --kind relay --version 0.2.2
```

Agents pick up the target on their own schedule. Move one kind at a time, and confirm each before advertising the next.

## Verify

<!-- verify: no-access-grant -->

Confirm the advertised version is what you set:

```sh
pathwardctl upgrade get-version --kind relay
```

Then confirm the agents actually registered on the new version and are serving:

```sh
pathwardctl relay ls
```

Finally, confirm access still works end to end. Request a registered application and look for a response that could only come from the upstream — an upgrade that leaves a relay registered but unable to bridge is a failure that `relay ls` will not show you.

Check that audit events written before the upgrade are still searchable, which confirms the backend came through intact:

```sh
pathwardctl audit --limit 20
```

## Roll back

Rolling back the control plane is a chart rollback plus, if the backend schema moved, a restore. **A Helm rollback is not a restore**, and it does not undo a backend migration.

Before rolling back, drain and stop the new recording writers for the same reason step 3 exists. Then roll the chart back and, if required, restore the backend and sealing key together.

Agents advertised onto a newer version need the old version re-advertised:

```sh
pathwardctl upgrade set-version --kind relay --version 0.2.1
```

That is refused as a downgrade if the policy forbids it, which is deliberate. In that case the agents are moved by reinstalling them, not by advertising backwards.

## Troubleshooting

**`upgrade check` reports a major boundary.** This is a manual migration. The automatic path deliberately refuses it; follow the release notes.

**A target is advertised but agents do not move.** Check the artifact was registered for that kind and version. An advertised version with no registered artifact is not installable.

**`set-version` is refused as a downgrade.** Lower targets are never reported as upgrades. Reinstall the agents at the intended version instead.

**Interrupted recordings do not recover after the upgrade.** Old writers were probably still running during the rollout. A recovery pass skips live leases and fences expired writers; an unleased old writer is indistinguishable from an abandoned recording.

**Agents fail at the handshake after the server upgrade.** The clients do not support the private signature algorithm the new server uses. Upgrade the clients from the same revision.

## Next steps

- [Versioning and skew](../../reference/versioning-and-skew.md) — the policy, the skew window and what is enforced.
- [Backup and restore](backup-and-restore.md) — test the restore before you need it.
- [Availability](availability.md) — what a rollout does to in-flight sessions.
