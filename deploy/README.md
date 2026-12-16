# pathwarden — containers and local Kubernetes integration

Installing from scratch? Follow the [operator quickstart](../docs/get-started/1-deploy-a-cluster.md) for the standalone control plane and separate app relay. Moving a cohort from Teleport? Use the [fresh-destination migration guide](../docs/get-started/migrate-from-teleport.md). The harness below is a separate, local integration deployment.

This directory packages the three production components (`pathward-server`, `relay`, `connector`)
plus the `pathward-mock` and `pathwardctl` test tools. The public integration harness creates an
isolated k3d cluster by default, installs the Helm chart in staged phases, sends one correlated HTTP
request through the connector → proxy → relay path, records the target observation, collects
redacted evidence, and tears the cluster down.

> Scope is local integration testing, not production. State is ephemeral, images are imported
> directly into the selected provider, and every run uses immutable run-scoped image tags, secrets,
> kubeconfig, cluster name, and artifacts.

## Layout

```
deploy/
  docker/Dockerfile          multi-stage static-musl → distroless build, five runtime targets
  k3d/cluster.yaml           pinned single-node k3s configuration (default)
  kind/cluster.yaml          pinned compatibility-provider configuration
  helm/pathwarden-cluster/   standalone combined Auth/Proxy; qualification-only two-pod profile
  helm/pathwarden-kube-agent/ separate app relay; no server or machine connector
  helm/pathwarden/           strict chart for server, relay, connector, sidecars, and role setup
  scripts/integration.sh     public setup/run/collect/teardown/measure interface
  scripts/federation-e2e.sh  separate two-control-plane federation scenario
  scripts/tests/             provider, Helm, lifecycle, redaction, and measurement tests
```

## Prerequisites

- Docker with a running daemon
- k3d `v5.9.0` for the default provider, or kind `v0.31.0` for compatibility measurements
- kubectl `v1.36.4`
- Helm `v3.19.0`
- `curl`, `jq`, `openssl`, `python3`, `gzip`, and GNU `timeout`

The harness verifies pinned provider, kubectl, and Helm versions before cluster creation.

## Quick start

```bash
# Clean build → cluster → staged convergence → baseline → collection → teardown:
deploy/scripts/integration.sh all

# Keep the ready environment across commands:
deploy/scripts/integration.sh setup
deploy/scripts/integration.sh run baseline
# Restart only the durable server and prove both client PIDs survive:
deploy/scripts/integration.sh run restart
deploy/scripts/integration.sh collect
deploy/scripts/integration.sh teardown

# Reuse already-built images for setup:
deploy/scripts/integration.sh setup --no-build

# Retain a failed/full-run cluster for inspection:
deploy/scripts/integration.sh all --keep

# Three complete runs and median metrics for either provider:
deploy/scripts/integration.sh measure --provider k3d --runs 3
deploy/scripts/integration.sh measure --provider kind --runs 3
```

Every operation is bounded by `PW_IT_TIMEOUT_SECONDS` (default `300`). Artifacts are written to
`target/pathwarden-integration/<run-id>/`; `result.json` is the stable machine-readable result.

## What gets deployed

| Component | Workload | Notes |
|---|---|---|
| control plane (`pathward-server`) | Deployment + Service `pathwarden-server` | proxy `:8443`, debug/health `:3434` (auth `:3025` only when role setup is enabled) |
| relay | Deployment `pathwarden-relay` | mounts an operator-owned ConfigMap, joins outbound, opens one reverse tunnel, and advertises every YAML-defined app |
| target recorder *(optional)* | `target-recorder` sidecar in the relay Pod | loopback-only correlated HTTP target; control endpoint is probe/port-forward only |
| connector | Deployment `pathwarden-connector` (gated on `connector.enabled`) | writes renewable credentials and owns local forward listeners |
| traffic generator *(optional)* | `traffic-generator` sidecar in the connector Pod | waits for the loopback forward and makes one correlated HTTP attempt |
| role-setup Job *(optional)* | PVC + Job `pathwarden-role-setup` | creates the integration access role with `pathwardctl` |

The target and generator do not have separate Deployments, ConfigMaps, or Services. Data traffic
uses Pod loopback; only the connector and relay own network paths.

The classic integration fixture runs the server with durable SQLite (`server.dev=false`) and
explicitly disables Pathways; it does not claim guest qualification. Connector credentials use a
persistent volume and `Recreate` rollout so a new Pod restores the existing identity and operation
journal rather than rejoining the same bot with empty state. Stage one disables the unused connector
claim until its first consumer is deployed, avoiding an unbound `WaitForFirstConsumer` claim during
Helm's readiness wait. Do not discard an enrolled claim to recover an indeterminate operation.

## Configuration

The server and connector read chart-rendered YAML ConfigMaps mounted read-only at
`/etc/pathwarden`; checksum annotations roll those workloads when their generated configuration
changes. The relay instead mounts the operator-owned ConfigMap and key selected by
`relay.config.existingConfigMap` and `relay.config.key`. The selected key is exposed read-only as
`/etc/pathwarden/relay.yaml`. Use immutable/versioned ConfigMap names and update the value to roll
relay Pods; the chart neither reads external ConfigMap contents nor watches content-only changes.
The connector also carries the integration correlation annotation, so a new baseline correlation
rolls only that Pod. Secrets stay in the Kubernetes Secret and are injected through `PATHWARD_*`
environment variables. The mock sidecars receive bounded, nonsecret traffic parameters as arguments.
See the [server and agent file contract](../examples/config/README.md). The integration chart still
generates a v1 server file. Both the provisioning job and the relay read the same selected agent
ConfigMap key. Set its proxy address to the reachable cluster endpoint, not the example's loopback.

Everything is parameterized through Helm values (`helm/pathwarden/values.yaml`). The most useful
knobs:

| Value | Default | Purpose |
|---|---|---|
| `image.prefix` / `image.tag` | `pathwarden` / `dev` | image references (must match what was built/loaded) |
| `secrets.joinToken` | `dev-token` | shared join token (server validates; relay/connector use); empty → reuse existing Secret's value |
| `secrets.encryptionKey` | `""` | empty → a stable random CA key is **generated** into the Secret on first install and **preserved on upgrade**; set explicitly to pin a key |
| `secrets.webAdminPassword` | `admin-dev-password` | local web-admin login password; empty → reuse existing Secret's value |
| `cluster.joinRoles` | `node,app,proxy,bot,pathway-user` | roles granted to joiners |
| `cluster.impersonateRoles` | `""` | roles a bot on the dev token may impersonate (`PATHWARD_JOIN_IMPERSONATE_ROLES`); set e.g. `app` so a connector can mint app certs / forward |
| `server.proxyPort` | `8443` | non-privileged proxy port (nonroot cannot bind <1024) |
| `server.service.type` | `ClusterIP` | use port-forwarding for local access |
| `server.adminUiEnabled` | `true` | serve the admin web console on the proxy ingress |
| `server.pathways.*` | enabled / `mock` / no-tunnel | Development defaults; production requires remote, tunnel readiness, and signed evidence |
| `relay.config.existingConfigMap` / `relay.config.key` | required | operator-owned relay YAML source; the key is mounted as `/etc/pathwarden/relay.yaml` |
| `connector.enabled` | `true` | gate the connector Deployment for staged convergence |
| `connector.persistence.*` | enabled / `1Gi` | durable identity and operation journal; supports an existing claim and storage class |
| `connector.forwards` | `[]` | local forward listeners; the integration generator uses the first over Pod loopback |
| `mock.responder.*` | disabled | target-recorder sidecar port, probe port, and resources |
| `mock.initiator.*` | disabled | correlation, body, bounded timeouts, probe port, and resources |
| `roleSetup.*` | disabled | development-only in-cluster access-role creation |

The harness additionally accepts `PW_IT_PROVIDER`, `PW_IT_RUN_ID`, `PW_IT_ARTIFACT_ROOT`,
`PW_IT_TIMEOUT_SECONDS`, `PW_IT_LOG_LIMIT_BYTES`, and the image/namespace overrides in `scripts/lib.sh`.

> **Hostname alignment:** set `proxy_addr` and `proxy_sni` in the external relay YAML to the proxy
> Service name (`pathwarden-server` for the default release) and port. The chart mounts that YAML
> verbatim; it does not derive or rewrite relay network settings.

### Qualified Pathways deployment

For production, set `server.dev=false`, `server.pathways.defaultBackend=remote`,
`server.pathways.requireTunnel=true`, and `server.pathways.profile.existingConfigMap`.
The ConfigMap must contain the profile, record, signature, and trusted public key selected
by `profileKey`, `recordKey`, `signatureKey`, and `trustedKeyKey`. Use an immutable,
versioned ConfigMap and roll the Pods when replacing evidence. Each file is mounted
read-only through an individual `subPath` bind mount because the loader rejects symlinks;
subPath files do not receive ConfigMap updates in place. File/ancestor ownership and modes
must satisfy the protected-file loader. Profile metadata references the remote host catalog,
not a catalog volume that must exist in the server Pod.

The host-side unit is [`systemd/pathways-host.service`](systemd/pathways-host.service).
Install the `pathways-host` executable at `/usr/local/bin/pathways-host`, provision the dedicated
`pathways-host` user/group and `kvm` group membership, and supply root-owned configuration under
`/etc/pathwarden`. The protected `pathways-host.env` file supplies `PATHWARD_JOIN_TOKEN`,
`PATHWARD_PROXY_ADDR`, `PATHWARD_PROXY_SNI`, and `PATHWARD_HOST_ID`; keep it mode `0600`.
The unit requires `/etc/pathwarden/root-ca.pem`, `/etc/pathwarden/firecracker.json`, and
`/etc/pathwarden/host-profile.json`. These public inputs must be readable by the service user
but not writable by group/others; protected path loading rejects symlinks and unsafe ancestors.
The environment file is read by systemd; remove its join token after successful first enrollment.
Use the complete configuration and signed catalog schema in
[`crates/pathways-firecracker/DESIGN.md`](../crates/pathways-firecracker/DESIGN.md).

The unit bind-mounts `/var/lib/pathwarden/catalog` read-only and uses
`/var/lib/pathwarden-pathways` as persistent private image/ownership storage (`0700`).
Set `run_dir` to exactly that state directory, not ephemeral `/run`: the host compares directory
device/inode with the exclusively flocked journal root before constructing the runtime.
Catalog directories/files must also be non-writable (`0555`/`0444`), canonical, operator-owned,
and free of symlinks/hard-linked files; a read-only bind mount alone does not satisfy descriptor
permission checks. The service delegates its cgroup subtree and grants only the current TAP
capability and `/dev/kvm` and `/dev/net/tun` device access. User/mount/network/PID namespaces
must be available; self-tests use an isolated namespace for TAP creation rather than assigning
a host address. No inbound host listener is published. Startup probes KVM, Firecracker
version/API, delegated cgroup, namespace, TAP, signed catalog and runtime-root prerequisites.
Mount setup, probe success or enrollment is not A13–A15 guest-isolation evidence.
Keep production admission and public ingress closed until the exact host runtime is qualified.

Retain the entire private state directory across restart. It contains the first-enrollment
operation marker, host identity, pinned anchor digest, generation fence and operation journal.
Missing/corrupt identity or a changed pin is not permission to bootstrap again with a token.
Enrollment/renewal timeout can be an indeterminate committed operation; resolve that operation,
do not delete state to force a retry. Leases last at most 15 seconds, renew every five seconds,
and cannot outlive source credentials. A new management connection advances generation and
invalidates old handles. Live or uncertain mutating records quarantine restart until inventory
reconciliation; disconnect and timeout never prove resource absence or release quota.
The application drains shutdown for up to 30 seconds; the unit allows 35 seconds before
systemd escalation. Mock requires explicit `--test-only-mock` and is not production support.

For an isolated qualification run, also set `server.pathways.qualify=true`,
`connector.enabled=false`, `roleSetup.enabled=false`, and `relay.replicas=0`; disable both
mock sidecars and leave the federation token empty. The chart passes `--pathways-qualify`,
binds server listeners to loopback, omits the server Service and unreachable kubelet probes,
and mounts only the candidate profile. Pod startup/readiness is not runtime qualification.
Use the executable/configuration fingerprints from `--pathways-inspect` for that exact
deployment. A prior signed record is intentionally unnecessary in this isolated mode.

Schema checks reject non-development mock/no-tunnel deployments and missing profile
references. Server admission independently verifies protected signed evidence and requires
a current authenticated runtime match; chart rendering alone does not establish that match.

#### WP7 recording guest: build before host enrollment

The [WP7 two-pod qualification design](../canon/ha-replica-forwarding/design.md) uses an unsigned **candidate**, not a prequalified guest. Build on a clean native Linux x86-64 machine with Python 3.11+, a C compiler/static libc, GNU `readelf`, Bash, coreutils, util-linux (`setpriv`, `setsid`, `mount`), iproute2 and e2fsprogs with tar input. No root, KVM, kubeconfig, registry credential, enrollment token or signing key is needed to build. Use the actual `pathward-server` executable intended for the serving image; a matching source version is not proof of matching executable bytes.

```bash
cargo build --release --locked -p pathward-server -p pathways-host -p pathway-agent
release_dir="${CARGO_TARGET_DIR:-target}/release"
inputs="$(mktemp -d)"
base=https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0
curl -fsSL "$base/firecracker-v1.17.0-x86_64.tgz" -o "$inputs/fc.tgz"
(cd "$inputs" && echo '06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558  fc.tgz' | sha256sum -c -) &&
  tar -xOzf "$inputs/fc.tgz" release-v1.17.0-x86_64/firecracker-v1.17.0-x86_64 > "$inputs/firecracker"
curl -fsSL https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20260107-89702a77e4c2-0/x86_64/vmlinux-6.1.155 -o "$inputs/vmlinux"
candidate="$(mktemp -d)"  # Private staging outside Cargo's target tree; retain the finished artifacts.
args=(--release-dir "$release_dir" --kernel "$inputs/vmlinux" --firecracker "$inputs/firecracker")
python3 deploy/scripts/build-wp7-recording-guest.py "${args[@]}" --out "$candidate/guest"
python3 deploy/scripts/tests/wp7-recording-image.py "${args[@]}" --candidate "$candidate/guest"
```

Retain `rootfs.ext4`, `manifest.json` and the exact release binaries and kernel/VMM in restricted artifact storage. The builder checks the kernel and VMM pins, constructs a fresh guest from an allowlist (never a host home or an existing disk), and fingerprints the release binaries, guest files, recipe and final ext4 bytes. `--expect RETAINED_MANIFEST --out NEW_DIRECTORY` rejects a different input or result. The image check rebuilds from that manifest and reads the filesystem back without mounting it. Use the reported kernel and rootfs hashes/sizes for the operator-owned signed catalog; the builder neither signs nor enrolls anything.

The guest has one non-root login, `wp7`; its login shell is the producer, not Bash. The release agent starts with `--record` and consumes only its finite MMDS capsule. Use a reachable numeric proxy address with verified SNI; there is no guest DNS configuration. Through the authorized guest SSH route use **non-PTY exec**, passing only a run nonce (1–32 ASCII letters, digits, `.`, `_`, `-`) as the command. Keep stdin open. Write `phase1\n` and capture numbered stdout through `WP7-PHASE1-DONE`; after B joins, write `phase2\n` and capture through `WP7-BARRIER`. Do not send `release\n` or close stdin before the crash. A local producer run tests this protocol, **not** remote admission or recovery.

For the live handoff, the operator must allocate a **disposable external host**, record its identity, install the pinned VMM and host binary, and supply the dedicated systemd unit, scoped devices, private journal and protected catalog described above. Do not repurpose the build workstation just because it exposes `/dev/kvm`. Compare the actual host, both serving images and their effective configuration fingerprints before independent HA3 review. Keep signing keys off the host and pods, grant the catalog pair only to the isolated owner, and retain journal authority until authenticated cleanup proves `Absent`. No host allocation or signature is implied by this recipe.

### Isolated Pathways fault and guest probes

These tools produce bounded observations, not a signed production-admission record.
The operator owns the isolated deployment, workload, protected credentials, independent
listeners, restart, and physical cleanup. Never point them at a production process.

Keep fixture databases, CA keys, credentials, pinned executables, signed catalogs,
and evidence outside Cargo's `target/` tree. Use a fresh cluster, host identity,
loopback ports, delegated cgroup, and private runtime directory when prior
authority is lost; never adopt uncertain old allocations or erase their receipts.
Generate an explicit private web-admin password even with the UI disabled, so
first boot does not log an automatically generated credential.
Authenticated create → Ready → delete plus a durable Absent receipt is a fixture
smoke, not release qualification. Reused diagnostic images must be identified as
such; an old diagnostic image's root exec request is blocked first by the host-default
resolver and then by the mandatory launch-audit guard, not because exec binaries are
missing. SSH authentication does not imply support for the exec requests required
by the guest probe.
The isolated `qualification_login` helper issues one-hour owner credentials.
Run it only with the isolated source stopped, into a new private directory; keep
previous evidence and credentials, then explicitly select the new directory in
the client. Concurrent offline issuance against a running source can fail its
conditional authority writes and is not a supported login path.

`scripts/pathways-journal-fault.py --plan PLAN --evidence EVIDENCE -- BINARY ARGS...`
starts the actual debug executable under GDB. The plan requires `target` (`host` or
`source`), `boundary` (`before` or `after`), `executable_sha256`, `source_sha256`, and
an optional `timeout_seconds` (at most 300). Host plans select `event` (`Trust`,
`Generation`, `Accepted`, `Sequence`, `Outcome`, or `Reconciled`); operation events
also require the original `operation_id`, and Accepted/Sequence/Outcome require
the serialized `action`. Sequence/Outcome additionally name the actual `journal`
file. Source plans select `phase`, `action`, and `operation_id` from the live
operation. Unsupported source/debug layouts fail closed. The probe inspects the
runtime selector, stops the matching inferior, sends SIGKILL through a pidfd, and
observes exit. Evidence says `injected`, **not qualified**. The caller must still
restart and establish exact-generation absence, retained/released quota, durable
tombstones, fencing, and non-resurrection. A supervisor killing all children is
not proof of daemon-only orphan recovery.

`scripts/pathways-isolation-probe.py --fixture FIXTURE --output EVIDENCE` requires:

- `ownership.profile`, `ownership.receipt`, and `ownership.ready`: the immutable
  profile, live v3 Attached receipt, and authenticated Ready response for one
  unexpired Pathway. Identities, image digests, profile digest, and the supervisor's
  boot-ID/start-ticks identity must agree. The receipt PID is the bubblewrap
  supervisor: the tool locates one digest-pinned Firecracker inside its exact
  cgroup and receipt-bound network namespace. Bubblewrap's nested user namespace
  must differ from the probe host's; it is not the parent namespace in the receipt.
- `ssh`: `host`, `user`, `key`, `certificate`, and strict `known_hosts`; `tunnel`:
  `address`, `server_name`, scoped TLS `certificate`, `key`, and pinned `ca`.
  The transport is OpenSSH through verified TLS with ALPN `pathward-proxy-ssh`,
  never a caller-supplied mock adapter. The scoped certificate's application-route
  extension must name the Pathway recorded in the ownership artifacts; successful
  TLS/SSH authentication remains required.
- Both `endpoints.allow` and `endpoints.deny`: complete IPv4/IPv6 TCP/UDP inventories.
  Each entry has `network`, `protocol`, literal `address`, and `port`; denial
  entries identify `scope` (`host`, `control_plane`, or `peer`). The operator runs
  actual nonce-echo listeners. Optional `host_address` names the independently
  reachable side of that same owned listener. A UDP send is not a delivery proof:
  the exact nonce must return. Positive controls run before/after denial attempts.
  Peer entries also require `peer_fixture`; their positive controls run through
  that distinct owner's authenticated guest tunnel, not a host-side substitute.
- Nonempty `sentinels`, `credentials`, `devices`, `processes`, and `inbound`
  inventories. Sentinels/credentials specify `host_path`, `guest_path`, `sha256`,
  and `scope`; processes specify live host `pid`, `start`, and `scope`; devices
  specify candidate `guest_path`. Host/control-plane/peer coverage is mandatory
  except for devices.
- Inbound entries require `address`, `port`, `protocol`, `scope`, and
  `guest_control_address`. All three scopes need both IPv4/IPv6 and TCP/UDP.
  An independently owned listener on the same guest port must answer local
  controls before/after the denial; UDP listeners must echo the exact nonce.
  Authenticated SSH may use vsock and does not prove a TCP listener exists.
  Host/control-plane entries additionally require `source_address`, `source_pid`,
  and `source_start`. The live service executable must match the profile and
  share the caller's network namespace. These are network-origin probes, not
  sockets opened by the service process itself. Peer entries instead require
  `peer_fixture`, with ownership and authenticated UID0 SSH/TLS configuration
  for a distinct live Pathway owned by a different owner and running in a
  different runtime network namespace; the connection originates inside that
  actual VM. Missing source topology is unqualified, never a skipped denial.

Guest UID0 is mandatory. The immutable minimal image need not contain Python:
the tool builds `pathways-guest-probe.c` statically with the host C compiler,
copies it into a private guest temporary directory, verifies its digest, and
removes only that owned directory afterward. Independent probes use at most four
workers, preserving each listener's before/after controls and phase ordering;
this does not extend finite authority. The host's `prlimit` bounds SSH output
without a thread-unsafe Python pre-exec callback. Missing static libc, `prlimit`,
guest `sha256sum`, credentials, root access, live runtime, IPv6 controls, or cleanup
produces nonzero/unqualified evidence. Keep protected evidence even on failure.
File bytes, credentials, and arbitrary guest output are not written to evidence.
Local helper/socket checks alone are not guest-isolation qualification.
The evidence envelope always reports `qualification: "unqualified"`: `status:
"passed"` means only that this bounded probe inventory passed. It does not cover
the complete Canon matrix or identify every enforcing control; a connection
timeout alone cannot establish isolation.

The real Auth API example `pw-authclient --example qualification` requires explicit
`PATHWARD_QUALIFICATION_ADDRESS`, `PATHWARD_QUALIFICATION_CLUSTER`,
`PATHWARD_QUALIFICATION_SERVER_NAME`, and `PATHWARD_QUALIFICATION_KEYS`.
Create additionally requires `PATHWARD_QUALIFICATION_PROFILE`; optional
`PATHWARD_QUALIFICATION_EGRESS` names the exact egress JSON fixture (otherwise
restricted with no allowed destinations). Access/SSH issuance requires
`PATHWARD_QUALIFICATION_LOGIN`. Optional
`PATHWARD_QUALIFICATION_ACCESS_TTL_SECS` requests an explicit bounded access TTL
(default 120 seconds); the server still enforces certificate and policy limits.
Its positional arguments are output directory, action, and operation/Pathway ID.
Protected response files are create-only.
The isolated `pathward-server --example qualification_login` bootstrap now takes
`database`, `output_dir`, `cluster`, `owner`, and `guest_login` in that order;
it is an operator fixture seam, not evidence of a public login flow.

Pin the source profile using `pathward-server --config … --pathways-inspect`
under the exact qualification environment. Its configuration digest covers
normalized settings and durable configuration authority, not the YAML file hash.

Measured so far: real before/after Trust journal SIGKILLs distinguished an empty
journal from its durable 96-byte record; host-local static probes completed
IPv4/IPv6 TCP/UDP echo controls and file/process checks. An actual Absent receipt
was rejected as unqualified. A real source `Admitted` precommit SIGKILL left no
durable operation or physical receipt; replay of the same authenticated request
after restart reached Ready. The isolated fixture tree was subsequently removed
externally, so its persisted evidence is unavailable and that run cannot support
release qualification. Remaining ownership receipts and uncertain allocations
must not be discarded.

The retained `root5e-full-isolation-result.json` records 47 passing checks against
two actual Firecracker guests owned by `root` and `qualification-peer`: authenticated
guest UID0, dual-stack TCP/UDP allows and denials with live controls, protected
files/credentials/processes/device denial, and twelve controlled inbound checks.
Host/control-plane inbound checks target guest-local loopback listener ports from
the pinned services' shared network namespace; peer checks originate inside the
other owner's VM against its private guest address. They are bounded topology
evidence, not an exhaustive route/address scan. Both guests were subsequently
authenticated-deleted and their exact receipts reached Absent. The evidence remains
`qualification: "unqualified"`: full journal-boundary recovery, the complete
acceptance matrix, and production deployment qualification are separate gates.

## Accessing the environment

```bash
# Watch pods come up
kubectl -n pathwarden get pods -w

# Health (debug port is on the pod, not the Service)
kubectl -n pathwarden port-forward deploy/pathwarden-server 3434:3434
curl -fsS http://127.0.0.1:3434/healthz && echo OK

# Admin web UI (ClusterIP default)
kubectl -n pathwarden port-forward svc/pathwarden-server 8443:8443
# then open https://localhost:8443/web/  (user: admin, password: secrets.webAdminPassword)
# Or set server.service.type=NodePort to reach https://localhost:8443/web/ directly.

# Logs
kubectl -n pathwarden logs deploy/pathwarden-server
kubectl -n pathwarden logs deploy/pathwarden-relay
kubectl -n pathwarden logs deploy/pathwarden-connector
```

The browser will warn about the TLS certificate name/issuer — expected for local testing; click
through (Advanced → proceed) to reach the sign-in page.

> **The web UI is served over HTTP/1.1.** The proxy ingress deliberately does not advertise the
> `h2` ALPN, so browsers negotiate HTTP/1.1 (the web bridge is HTTP/1.1-only). This is transparent
> to users — just noted so the lack of HTTP/2 isn't mistaken for a fault.

## Integration lifecycle and evidence

`integration.sh setup` creates or validates a run-scoped cluster, writes a private kubeconfig, imports
the five runtime images, and converges staged Helm phases. The integration server uses encrypted
SQLite on a PVC; relay identity uses its own PVC. Readiness is condition-based; fixed sleeps are used
only as polling intervals.

`integration.sh run baseline` rolls the connector with a fresh correlation, then asserts generator
status, response identity, exact target observation, relay registration, and connector-forward
readiness.

`integration.sh run restart` records the host operating-system PIDs of the relay and connector,
establishes traffic, replaces only the server pod, and requires its durable backend, encryption key,
cluster identity, and Service endpoint to remain unchanged. It then proves the client PIDs are
unchanged, the server DNS target changed, two concurrent new connector-forward requests traverse the
restored authenticated relay, recovery stayed within `PW_IT_TIMEOUT_SECONDS`, and the old server pod
was removed. Detailed evidence is written to `restart-proof.json`.
The Linux harness resolves nested containerd IDs through the node's Docker process list and exact
host `/proc` cgroup membership; those IDs are not containers in the host Docker daemon.

`integration.sh collect` records Helm status, redacted rendered values/manifests, workload inventory,
events, descriptions, current/previous container logs, traffic observations, and tool/image versions.
Every capture has a byte bound; `truncation.txt` names truncated artifacts. Known secret values,
base64 forms, bearer credentials, and secret-bearing fields are centrally redacted.

When setup or a scenario fails before its generator result is terminal, retain the run directory
and inspect the generator JSON together with both connector containers:

```bash
kubectl -n pathwarden logs deploy/pathwarden-connector -c connector --previous
kubectl -n pathwarden logs deploy/pathwarden-connector -c traffic-generator --previous
kubectl -n pathwarden get pods -l app.kubernetes.io/component=connector -o wide
```

The generator target is the connector Pod loopback forward (`127.0.0.1:9100` for the first
configured forward), not a Service or external ingress. A lifecycle log stating connected/valid/ready
does not by itself prove that the connector process remains available; the generator result and
container restart state are required evidence.

`integration.sh measure` runs the same lifecycle repeatedly. `measurements-<provider>.json` contains
raw samples and medians for cluster-create-to-ready time, scenario duration, incremental provider
container memory, and compressed runtime image sizes. Memory sampling starts synchronously before
cluster creation and continues through deployment and the scenario, with a 500 ms pause between
completed Docker queries. Incremental memory subtracts the initial owned-container sample (zero
for a fresh cluster). Sampling covers persistent workload nodes: the single-server/no-agent k3d
profile, or kind nodes. It excludes transient bootstrap/image-import helpers, image-build containers,
and the pre-existing Docker daemon.
Sampler shutdown drains an in-flight query before summarizing its final sample; Docker statistics
and provider-container queries are bounded by the configured operation timeout.

Latest owned k3d acceptance used three fresh clusters and the pinned tools above:

| Measurement | Observed | Target | Result |
| --- | ---: | ---: | --- |
| Median readiness | 66.703 s | 45 s | Missed advisory target |
| Median full baseline | 73.447 s | 90 s | Met |
| Largest sampled node-memory peak | 554.7 MiB | 2 GiB | Met |
| Largest compressed runtime image | 22.6 MiB | 50 MiB | Met |

These timings include cached image preparation and compressed-image measurement; the full baseline
ends at the passing scenario result, before diagnostic collection and teardown. All three functional
runs passed, but that does not erase the readiness-budget miss or qualify kind, Pathways, or a release.
Exact images, raw memory samples, retained failures, and the separate server-restart proof are linked
from the acceptance manifest (`specs/immediate-security-and-resilience-hardening/acceptance-evidence.json`).

The separate `federation-e2e.sh` uses the same private provider adapter and isolated kubeconfig for
the two-control-plane trust/tunnel scenario. It deletes clusters it creates unless `--keep` is set.

## Workload-cluster app agents

Use the separate [`pathwarden-kube-agent` release](helm/pathwarden-kube-agent/README.md)
for an outbound app relay. The workload namespace gets no control-plane Deployment,
administrative identity, sealing key, or Kubernetes API permissions.

## Limitations (by design, for local testing)

- **Single-node durable state.** The integration control plane uses encrypted SQLite on a
  `ReadWriteOnce` PVC. This deliberately proves restart recovery, not horizontal coordination.
- **distroless images have no shell.** Use harness artifacts, `kubectl logs`, probes, and
  `kubectl debug` ephemeral containers for ad-hoc inspection.
- **Architecture.** Images build for the local Docker architecture (amd64/arm64) so they match the
  selected provider node; cross-architecture builds are out of scope.
- **Web UI is HTTP/1.1.** The proxy serves the browser web app over HTTP/1.1 only (it does not offer
  the `h2` ALPN). Functionally complete for the admin console; HTTP/2 is simply not negotiated.
