<!-- doc: guide capability -->
# Enrol Pathways

> **Status:** Preview · [Evidence](../../../crates/pathways/)

Create ephemeral virtualized targets on demand, reached through Pathwarden and destroyed when the work is done.

> [!IMPORTANT]
> Public ingress stays closed until the full host-hardening qualification passes. Mock and loopback development checks are **not** host-isolation qualification, and a successful probe, mount or startup is not isolation evidence.

## How it works

A Pathway is a virtual machine created as part of granting access and destroyed afterwards. The lifecycle of the target and the lifecycle of the access are the same lifecycle, which is why a role grants the Pathway rather than a hostname.

The host that runs Pathways is a protected component in its own right. It holds a signed catalogue of what it may run, a durable ownership journal, and restricted access to the virtualization, networking and resource-control interfaces. Its runtime identity and the fingerprints of its executable and configuration are pinned, so a changed binary or configuration is detectable rather than silent.

**Admission reserves capacity atomically** — owner, cluster and selected-host capacity — before any credential is released or anything is provisioned. Quota and utilization are durable, not process-local counters. Unavailable or malformed usage is an error, not zero utilization, so an uncertain state fails closed rather than appearing as free capacity.

Create and delete require an `Idempotency-Key`. Retry an uncertain request with the **same** key and unchanged content; never assign a fresh key merely because a response was lost, because that is a new intended operation. `pathward --operation-id <ID> pathway …` resumes a persisted client operation.

## Prerequisites

- A cluster, and an enrolled Pathways host with its signed catalogue, pinned profile and private state directory.
- A role granting Pathway creation, and a quota.
- The host's state directory and its private `runtime` child kept together. A different immutable profile requires a **separately enrolled host**; do not overwrite identity or journal state to bypass the binding check.
- An administrator credential with the four `PATHWARDCTL_*` values set, for the administrative checks.

## Step 1 Create a Pathway

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" pathway create --backend mock --ttl-secs 600
```

The backend selects the hypervisor. `--network` chooses the network mode and `--egress` chooses whether egress is restricted; `--vcpus`, `--mem-mib` and `--disk-mib` size it. The time-to-live bounds its existence.

Capacity is reserved before anything is provisioned, so a refusal here means quota or host capacity, not a failed boot.

## Step 2 Read it back

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" pathway list
```

Use `pathway get <ID>` for one Pathway. Adding `--headless` to `get` requires a one-time native approval before it can be read, which is the control for non-interactive access.

## Step 3 Use it

Reach the Pathway through its own access path — `pathway ssh` for a shell. A protected Pathway carries its own action approval, so this is a different workflow from ordinary [SSH](ssh-servers.md) on a direct port. Do not read a result from one as evidence about the other.

## Step 4 Delete it and confirm cleanup

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" pathway delete 01HV000000000000000000
```

**Only acknowledged cleanup releases the reservation.** A failed or disconnected runtime can still consume capacity, and unknown provisioning outcomes retain their operation identity, generation and reservation. Retrying a completed deletion does not release the reservation twice.

Never delete key-value metadata or reset counters to clear an uncertain runtime. That removes the accounting without removing the resource.

## Verify

### Allowed

The granted identity creates a Pathway, reaches it, and sees it in the listing:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" pathway list
```

The Pathway appears with the owner, generation and host binding you expect.

### Denied

An identity without the Pathway grant is refused creation, and an identity that owns no Pathway cannot read or delete another owner's:

```sh
pathwardctl pathway list
```

Administering Pathways across all owners is a separate administrative capability from using one. Holding access to a Pathway does not grant the ability to list or delete other people's, and a stale page receives an access denial rather than resetting a successor's work.

## Roll back

Delete the Pathway and confirm the reservation was released. If cleanup is uncertain, leave it quarantined rather than forcing it.

The operator **Hide (cleanup pending)** action removes only the generation-specific listing. Its confirmation explicitly **retains cleanup responsibility and quota**, and recovery keeps a durable tombstone bound to the original owner, pathway, generation, provision operation, host binding and opaque physical resource.

A host disconnect, failed status or timeout is **not absence**. An accepted absence proof names that exact ownership and the digest of its durable receipt.

## Troubleshooting

**Creation is refused with capacity available.** Uncertain legacy allocations raise a durable admission blocker rather than appearing as zero capacity. Do not clear the blocker to regain capacity; authenticated ownership migration or evidenced cleanup is required.

**A deleted Pathway still consumes quota.** Only acknowledged cleanup releases the reservation. Check for exhausted or quarantined cleanup work rather than resetting counters.

**Retry cleanup does not restore anything.** It opens another bounded attempt window. It does not unhide the Pathway, restore guest authority or release quota, and it requires a current administrator admission, the exact cleanup revision, and accepted audit in the same conditional transaction.

**A record appears as Unowned.** Malformed or unverifiable legacy records are retained verbatim in audited quarantine. The original is neither deleted nor implicitly adopted. The operator view exposes the source key, revision and reason, not the raw payload.

**A retried request created a second Pathway.** A fresh `Idempotency-Key` is a new intended operation. Reuse the same key with unchanged content for an uncertain retry.

**The host refuses to place or provision.** A host in recovery-only mode cannot place, provision, start or widen egress. Inventory, outcome queries and restrictive cleanup stay available. Unsupported recovery capability is explicit, never an empty inventory proving absence.

## Next steps

- [Pathways](../../core-concepts/pathways.md) — the concept and the isolation boundary.
- [Capability status](../../introduction/capability-status.md) — the current state and evidence.
- [Audit events](../audit-and-recording/audit-events.md) — what admission and cleanup record.
