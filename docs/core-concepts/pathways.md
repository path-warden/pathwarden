<!-- doc: concept -->
# Pathways

A Pathway is an ephemeral virtualized target that Pathwarden creates on demand and destroys when the work is finished. Access is granted to the Pathway rather than to a long-lived host.

## What problem it addresses

A persistent host accumulates obligations. It has to be patched, inventoried, monitored and trusted, and between tasks it sits there as a standing target with credentials that remain valid.

A Pathway exists for the duration of one task. There is no host to patch between tasks because there is no host between tasks, and nothing to compromise in the gap because the gap contains nothing.

## How it differs from enrolling a resource

Enrolling an application or an SSH host registers something that already exists and keeps existing. A relay next to it serves it for as long as both are running.

A Pathway is created as part of granting access. The lifecycle of the target and the lifecycle of the access are the same lifecycle, which is why the role grants the Pathway rather than a hostname.

## Isolation

Pathways run as virtual machines rather than as shared processes, on one of several supported hypervisor backends. The isolation boundary is the virtual machine, not a namespace or a container runtime, which is what makes a Pathway appropriate for work that should not share a kernel with anything else.

The host that runs Pathways is itself a protected component. It holds a signed catalogue of what it may run, a persistent ownership journal, and restricted access to the virtualization, networking and resource-control interfaces it needs. Its runtime identity and the fingerprints of its executable and configuration are pinned, so a changed binary or a changed configuration is detectable rather than silent.

## Ownership

Every Pathway has an owner, and the ownership journal is durable. That matters for two reasons: an operator can see what exists and who is responsible for it, and a Pathway cannot outlive the accounting that says it should exist.

Administering Pathways across all owners is a separate, administrative capability from using one. Holding a role that grants access to a Pathway does not grant the ability to list or delete other people's.

## What it is not

A Pathway is not a container platform, and it is not a general compute service. It is a target that Pathwarden can grant access to and then remove. The work it runs is whatever you put in it; the point is that the target does not persist and does not need standing trust.

Pathways have no equivalent in the systems Pathwarden is usually compared with, so there is no migration path to describe. It is a capability you adopt rather than one you move.

## Where to go next

- [Zero Trust Access](../zero-trust-access/index.md) covers enrolling resources, including Pathways.
- [Capability status](../introduction/capability-status.md) records the current state and the evidence.
- [Architecture](architecture.md) covers where the Pathways host sits relative to the control plane.
