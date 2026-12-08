# pw-pathways-firecracker — Design

## Boundary

The Linux Firecracker adapter implements `pw_pathways::VmBackend`. Production requests arrive
through the authenticated host RPC, which verifies the audit release against the exact provision
scope, including the Root-injected identity. The Root does not construct a local Firecracker
backend or mount the host catalog. `MockBackend` retains its opaque mock image references; there
is no development switch or unsigned-path fallback in the Firecracker catalog.

Catalog and filesystem verification is not guest isolation qualification. The production profile
and public-ingress gate still require real runtime, guest, egress, fencing, and recovery evidence.
An API response alone does not prove guest readiness.

The crate forbids unsafe code, unwrap, expect, and panic. Safe `rustix` interfaces provide
no-follow descriptor traversal, exclusive allocation, reflinks, and cgroup control.

## Configuration

`FirecrackerBackend::new(FirecrackerConfig, Arc<dyn RuntimeAuthority>) -> Result<Self>` validates
protected catalog inputs and pins the catalog and private-state directories. Source runtime
authority is mandatory; raw `provision` cannot bypass an audit-released egress snapshot.
`FirecrackerConfig` has `binary`, `bubblewrap`, `cgroup_root`, `run_dir`, and `catalog` fields.
The exported `CatalogConfig` contains `root`, `manifest`, `signature`, and `trusted_key` paths.

Example host configuration, with operator-provided signed artifacts at the named locations:

```json
{
  "binary": "/usr/local/bin/firecracker",
  "run_dir": "/var/lib/pathwarden-pathways/runtime",
  "bubblewrap": "/usr/bin/bwrap",
  "cgroup_root": "/sys/fs/cgroup/system.slice/pathways-host.service",
  "catalog": {
    "root": "/var/lib/pathwarden/catalog",
    "manifest": "/etc/pathwarden/catalog.json",
    "signature": "/etc/pathwarden/catalog.sig",
    "trusted_key": "/etc/pathwarden/catalog-operator.pem"
  }
}
```

`cgroup_root` must be this host service's delegated cgroup-v2 subtree, not a shared host parent.
The main service process belongs in a child subgroup (for systemd, `DelegateSubgroup=host`);
the delegated root must already enable the CPU, memory, and pids controllers. Missing delegation
fails closed. Each VMM receives its requested CPU quota, guest memory plus 128 MiB of VMM overhead,
zero swap allowance, and a 64-task limit. There is no host CIDR, host bridge, NAT, or uplink.

Use persistent storage for `run_dir`: it contains both private images and durable ownership
receipts. Do not put production ownership receipts in an ephemeral `/run` or container layer.
The configured directories must already exist and have canonical absolute paths. Their ancestors
must be owned by root or the service identity and must not be group/world writable. The catalog
root and all descendants are non-writable directories/files, normally `0555`/`0444`, owned by the
operator. Catalog files with multiple hard links are rejected. Private allocation directories are
`0700`; receipts and writable rootfs files are `0600`; private kernel copies are `0400`.

The host service in `deploy/systemd/pathways-host.service` binds only the catalog read-only and
provides a persistent private state directory. It does not mount host catalog/state into the Root.
Installing the service does not qualify the runtime for production admission.

## Signed catalog format

The UTF-8 JSON manifest has version `1` and rejects unknown fields:

| Field | Meaning |
| --- | --- |
| `version` | Integer `1` |
| `catalog_root` | Exact canonical absolute root configured on the host |
| `policy_revision` | Nonempty operator policy revision, at most 128 bytes |
| `images` | Map from `sha256:` plus 64 lowercase hexadecimal digits to an image entry |
| `owners` | Map from authenticated owner name to a nonempty array of permitted image pairs |

Each image entry has `kind` (`kernel` or `rootfs`), a canonical relative `path`, and nonzero
`size_bytes`. Each owner pair has `kernel` and `rootfs` digest references. Both must resolve to
entries of the corresponding kind. Duplicate paths, absolute paths, traversal, symlinks, device
files, FIFOs, writable inputs, and out-of-root references are not accepted.

Sign the **exact manifest bytes** with the existing offline artifact-signing format:
`pw_upgrade::sign_artifact(operator_private_pem, manifest_bytes)`. Verification uses
`pw_upgrade::verify_artifact` with the pinned operator ES256 public key. The detached signature,
manifest, and public key are bounded protected files, read through the same descriptor walker as
qualification inputs. No image build or provisioning pipeline is introduced. Replacing a catalog
requires restarting the host and updating the corresponding qualification evidence.

The owner is decoded from the certificate in the audit-bound, Root-overwritten injected identity.
That decoding selects the catalog grant; it is not a substitute for host RPC authentication or
certificate verification. Caller labels do not select an owner. A missing injected identity,
expired certificate, unknown owner, unauthorized digest pair, or arbitrary host path is denied.

## Descriptor and copy integrity

`pw_pathways::protected` is shared with qualification. It walks from a pinned directory using
`openat`, `O_NOFOLLOW`, directory flags, regular-file checks, and nonblocking final opens. It
checks the opened descriptors rather than performing a separate pathname stat followed by open.

`catalog.rs` hashes the exact signed length from each opened image descriptor, rejects size and
metadata changes, and rewinds the descriptor. Those descriptors, not reopened catalog pathnames,
are passed to `layers.rs`. Replacing a catalog pathname after verification cannot substitute the
source of the copy. Changing the opened source's contents causes destination verification to fail.

Each allocation creates a private kernel and a private writable rootfs. `FICLONE` is attempted
first. Unsupported or failed cloning falls back to a bounded-buffer sparse copy that seeks over
zero blocks. The destination's complete length and digest are verified and persisted before it
can be configured in Firecracker. Each destination has a distinct inode and a single hard link.
Firecracker receives the concrete private kernel and rootfs paths; only the private rootfs is
configured with `is_read_only: false`. No implicit overlay mechanism is assumed.

`disk_mib` is a total storage reservation, not a request to resize the guest filesystem. Admission
requires twice the sum of the signed kernel and rootfs lengths to fit that reservation: immutable
bases plus both private copies are charged, even when reflinks physically share blocks. The Root's
durable reservation remains charged through creation and cleanup-pending states.

## Ownership and lifecycle

An exclusive, fsynced receipt claims the operation-generation pair before image allocation. The
private directory name contains a random UUID and an operation-generation hash suffix. Receipts
bind owner, pathway, operation, generation, image digests/sizes/inodes, phase, process incarnation,
cgroup intent/device/inode, and pinned namespace identities. Version 2 rejects legacy receipts;
they must not be silently reused. Receipts contain no delegated private key. Atomic replacement
is followed by
directory fsync. A repeated operation-generation claim is denied, including after confirmed
absence; an uncertain layer is never reused for a new runtime.

Source runtime authority is acquired before catalog verification or private copying. The retained
driver owns and joins blocking verification/copy work off the async executor, even when the
provisioning RPC is cancelled. Failed copy or ambiguous creation retains durable ownership for
reconciliation, while the Root retains its reservation. Do not delete pending receipts based on
age or infer absence from a missing host response.

After private copies verify and source authority is rechecked, provisioning persists cgroup boot
intent and prepares the isolated two-TAP userspace-egress link. The sandbox child cannot fork or
exec until its cgroup/process/namespace receipt is persisted and the startup gate is released.
The retained runtime owner, not the provisioning RPC, owns the packet-engine and sandbox tasks.
Opaque handles must exactly match that live owner. Missing owners require reconciliation and
cannot be resurrected from a serialized handle.

Configuration sends machine, boot-source, private-drive, network-interface, and MMDSv2 requests
over the private Unix socket. The finite guest capsule's independent digest and generation are
kernel arguments. `start` issues `InstanceStart`; readiness requires a running VMM, live root
authority and packet engine, and fresh source proof of the exact authenticated guest registration.
The host clears MMDS after that proof. Connection metadata uses the pathway ID, not the allocation
ID. Policy updates use the engine's joined revision acknowledgement.

The API client uses bounded HTTP response framing, not socket EOF. Firecracker 1.17.0 returns
`Connection: keep-alive` even when the request asks for closure. Headers are limited to 16 KiB
and 32 fields; bodies to 128 KiB. Duplicate/missing lengths, transfer encodings, truncated bodies,
and nonempty 204 responses fail closed. The operation fence is checked again after the response.

Destruction is deny-only: an expired operation fence cannot prevent cancellation or reaping.
The autonomous driver cancels egress, kills the dedicated cgroup, joins the owned child and engine,
and requires empty cgroup/namespace teardown before deleting sockets or private images. The root
guard acknowledges STOPPED only after that driver joins; a cleanup timeout retains the driver
handle and never fabricates an acknowledgement. Image cleanup verifies inodes and link counts,
refuses substituted/shared files, persists removal, and records `Absent`. Unknown or unattached
effects retain their durable intent for reconciliation.

## Verification

`catalog_tests.rs` covers rejection before allocation, signature and owner boundaries, traversal,
symlinks and special files, pinned-descriptor path substitution, cross-owner write isolation,
changed-source copy rejection, shared-layer boot rejection, and cleanup blocked by a live process.
It also verifies ownership after reopening the store and rejection of operation reuse after failure
or confirmed absence. Qualification's existing protected-input tests exercise the shared walker.

The real filesystem smoke exercised Btrfs private copies and a cross-filesystem sparse copy to
tmpfs, with real file writes and a live process guarding cleanup. This proves the image/storage
boundary, not a booted Firecracker guest or host isolation. Real-host qualification owns that
separate evidence; mock handles and an API response must not be presented as proof of isolation.

A real Firecracker 1.17.0 smoke exercised the hidden sandbox startup gate and production API
client inside an isolated delegated user service. EOF denied execution. GET/PUT/GET observed
the configured vCPU/memory values without waiting for connection closure. The VMM had distinct
user, mount, PID, IPC, UTS, and cgroup namespaces, the pinned private network namespace, zero
effective capabilities, `NoNewPrivs=1`, and no host home or cgroup filesystem mount. Cgroup kill,
process joins, namespace-supervisor join, and `populated 0` preceded cleanup.
The API socket has its own empty private `runtime/` directory. Only that directory is mounted
writable at `/runtime`; mounting the allocation directory would expose a writable kernel alias.
The smoke checked read-only kernel/VMM mounts, the writable private rootfs, and absence of
kernel/rootfs aliases beneath `/runtime`.

A subsequent smoke called production `sandbox::launch` with the rebuilt host executable,
persisted its receipt before release, denied a revoked startup gate, exercised the real VMM API
and controller limits, and joined sandbox/network teardown after fence loss. Repeated stop
succeeded without signaling another process. The integrated host typechecked and all seven
Firecracker storage/HTTP tests passed. Neither smoke proves a booted guest, bootstrap consumption,
full source-lease ownership, or authenticated egress. Public-ingress qualification remains closed.

`http::tests` retains regressions for a complete response on an open keep-alive socket and for
ambiguous, unbounded, or truncated response framing.

A later isolated end-to-end run booted the signed guest, obtained authenticated Ready, and
exercised non-root SSH plus a guest-root probe. Missing bootstrap digest, wrong pathway,
wrong generation, wrong digest, malformed trust, and once-consumed replay were denied.
Guest-root reads of the selected host canary, owner private key, source database, peer rootfs,
and host process-canary paths were denied; the host process incarnation remained unchanged.
Using the actual captured delegated leaf, renewal and further same-route issuance both returned
403. SSH remained live through the ten-second continuity observation. Authenticated deletion
was followed by verified process, private-allocation, and runtime-cgroup absence plus the
durable absence receipt.

That successful lifecycle does not erase intermittent authority-continuity failures observed
in other runs, qualify restricted egress, or prove crash recovery. Failed or unacknowledged
attempts retain ownership and quota. Production admission and public ingress remain closed
until the separately required fencing, recovery, and isolation evidence is complete.

Owned-unit SIGKILL probes also observed allocation intent before attach, configured runtime
before start acknowledgment, and a running VM before readiness acknowledgment. The latter
probe revalidated the recorded process incarnation and exact cgroup while the unit was frozen.
The destruction probe froze the host after the source committed `DestroyRequested` and before
the host acknowledged destroy. In that case revocation-driven teardown had already written
`Absent`; the destroy RPC had not yet entered the host journal. Killing the host still made the
authenticated delete fail, and the source retained the exact creation reservation and quota.
This proves acknowledgment-loss retention, not recovery or a crash inside the host destroy
journal's accepted-to-outcome interval; those distinct journal transitions belong to recovery
qualification.

## Restart recovery ownership

The mode-0700 runtime directory is the `runtime` child of the host's protected state directory.
Version-3 receipts retain the original host process incarnation and directory/cgroup device
and inode identities. Reopened cleanup requires the old owner to be gone and checks those
identities before touching resources. Legacy non-absent or unattributed resources quarantine;
neither a missing management connection nor a malformed receipt proves absence.

Inventory serializes metadata publication with scans and retained-owner publication, avoiding
quarantine of partially published allocation metadata. Pages contain at most 16 entries, but
their recovery-required flag reflects the complete physical inventory. Live owned allocations
are not orphan cleanup requests. An absence proof hashes the actual durable absent receipt.

On 2026-09-29, the fixed namespace-descriptor handoff booted a real Firecracker guest to
authenticated Ready. SIGKILL of the owned host left the allocation receipt attached and the
reservation unreleased. Restart with the same profile and ownership journal produced an
absent receipt, removed the private allocation and runtime cgroup, and released quota.
The source tombstone retained the original generation and host binding; its proof digest
matched the physical receipt. This is one measured host-loss/restart scenario, not a claim
that every journal boundary or the complete isolation matrix has been qualified.
