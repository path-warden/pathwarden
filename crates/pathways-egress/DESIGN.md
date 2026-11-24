# pw-pathways-egress — Design

## Purpose and authority

The host-side egress engine terminates guest Ethernet traffic in a userspace TCP/IP
stack. It does not run inside the guest and does not depend on guest cooperation
for isolation. Governing design: Canon `OKF-GV1NPDETQFF1`, D11; requirements:
`OKF-765QEJJMF2T2`.

Public ingress remains a separate, closed capability. Engine readiness is not a
claim that a Firecracker runtime, delegated agent, or application proxy is ready.

## Linux packet path

```text
Firecracker virtio-net — tap-fc — br-guest — tap-engine — EgressEngine
                                                          |
                                                guarded socket forwarding
```

`network::prepare` starts a bounded user/network/PID-namespace helper. The bridge
has exactly two TAP ports, no configured IP addresses, no default route and no
physical uplink. Kernel address autoconfiguration and forwarding are disabled;
inet chains default to drop and bridge forwarding permits only the two TAP ports.
The helper transfers owned TAP and pinned namespace descriptors, not a PID-based
namespace lookup. Control-channel loss tears down namespace ownership.

Production assigns `tap-fc` exclusively to Firecracker. Diagnostic mode returns
an exclusive guest TAP instead; the caller must take it before engine preparation.
Sharing a single TAP queue does not mirror packets.

`engine::EgressEngine::prepare` builds the interface and bounded staging queues;
`run` owns packet processing, admissions, forwarding and teardown.
`EngineHandle::{status,update,stop}` controls that owner. Updates use an expected
revision and bounded command/acknowledgement deadlines; lost acknowledgement
fences the engine rather than retaining a permissive revision.

The pinned `smoltcp = 0.14.0` dependency enables only Ethernet, IPv4/IPv6, TCP/UDP
and standard-library support. `.cargo/config.toml` sets
`SMOLTCP_IFACE_MAX_ADDR_COUNT=3`: the interface needs its IPv4 address, private
IPv6 address and Ethernet-derived IPv6 link-local address. Builds outside this
workspace must preserve that setting. The upstream default of two addresses
cannot prepare the reference interface; preparation fails rather than discarding
an address.

## Packet admission

`packet::classify_frame` validates lengths, checksums, source MAC/IP binding,
transport and configured gateway control exchanges before AnyIP sees a frame.
IPv4 DF is permitted; fragments, IPv6 extension/fragment chains, unrelated
EtherTypes, arbitrary protocols and routed ICMP are rejected. ARP requests may be
broadcast or addressed to the gateway; their target hardware field is unspecified
by ARP and is not treated as a source identity. ARP replies bind both endpoints.
NDP is restricted to the configured gateway/guest exchanges.

For a new TCP tuple, the engine holds one payload-free SYN, reserves bounded
socket storage and awaits fresh authority. Retransmissions share that pending
admission. Only then does it install an exact-destination listener, dispatch that
single SYN, and verify the bound local/remote tuple. There are no standing
wildcard listeners. An RST during the passive handshake can return smoltcp's
socket to `Listen`; the post-ingress ownership hook immediately aborts that socket
before another held SYN can be dispatched. A reset cannot reopen an old admission
to a different guest tuple.

UDP admissions hold the first datagram. Shared destination sockets retain
per-peer association ownership and queues. Replies explicitly carry the original
source IP/port; zero-byte datagrams remain datagrams, not EOF. Associations expire
after 30 seconds idle. TCP uses byte-stream forwarding after stack admission;
UDP never passes through an undelimited byte stream.
The TCP handshake has a bounded timeout; established TCP inactivity does not
inherit UDP's 30-second limit. SessionGuard remains responsible for its lifetime.

The runtime caps flows at 1,024, pending admissions at 64, outbound staged frames
at 32 and accounted capacity at 256 MiB. The capacity calculation includes fixed
engine storage and a conservative per-flow reservation, including host socket
buffers. Exhaustion denies new work without evicting an unrelated live flow.

## Policy, DNS and application streams

`EgressPolicySnapshot` carries a revision, backend-neutral `EgressPolicy` and a
canonical guest DNS hostname → exact application identity map. DNS normalization
never rewrites the application identity used by the trusted proxy. Multiple aliases
may identify one application; previously assigned synthetic addresses cannot be
retargeted to a different application. `DestinationPolicy` matches DNS label
boundaries and IP literals. Guest payloads are not hostname or credential evidence.

Publication, host RPC and engine updates share snapshot bounds: 256 application
aliases, 1,024 allowed destinations and 48 KiB of serialized snapshot data. The
last bound reserves space for runtime identities inside the 64 KiB authority
request. Oversized updates are rejected before publication or revocation.

`DnsResolver` handles bounded TCP/UDP DNS requests. It maintains bounded,
short-lived name/address bindings and stable internal-app aliases. A flow must
refresh its selected name after obtaining a fresh guard; a changed answer cannot
reuse an old destination binding. The cache retains the complete validated
dual-stack lookup; only the wire answer is filtered to the requested A/AAAA type.
An AAAA question therefore cannot evict the same name's current IPv4 grant,
nor can an A question evict its IPv6 grant.
`SystemResolver` uses cancellable asynchronous Hickory resolution with a bounded
timeout and answer count, not detached blocking `getaddrinfo` workers.

`EgressAuthority` is supplied by the authenticated control-plane integration.
Its `admit` returns a one-shot `AuthorityGrant`: a `SessionGuard` and, for an
internal TCP application only, an already scoped proxy stream. An application
admission without that stream is rejected. External and DNS admissions must not
carry an application stream. `SocketDialer` connects numeric external destinations
only and has no direct-socket fallback for an internal application. Internal UDP
applications are denied.

The authority integration must validate current owner, runtime/generation,
expiry, lock, policy and destination predicates. Application credentials and
branded-header processing belong to the existing trusted proxy path, never the
guest. An arbitrary implementation of the authority trait is not production
proof of those predicates.

The control plane publishes policy through an audited conditional batch tied to
current actor/owner authority, owner egress-mode limits, runtime reservation and
operation ownership. Policy and catalog backend revisions fence each flow.
Changing a catalog row while retaining its textual marker still revokes old
grants. Runtime-root authority deliberately excludes policy and lifecycle revisions
that legitimately change during cutover.

Accepted publication and joined host acknowledgement are separate journal states.
Missing acknowledgement leaves the accepted revision pending; it never restores
the prior permissive policy. An identical operation retries delivery, while changed
intent and an overtaking operation are denied. Recording the host ACK does not
rewrite the policy row or invalidate newly admitted flows.

Internal application streams originate in the control plane. The trusted connector
opens the proxy socket first and derives the app-scoped certificate for that exact
connection's local source address. Ordinary certificate issuance retains its source
IP restriction; neither a guest nor a host receives the owner's private credential.


## Joined revocation and shutdown

The existing SessionGuard monitor supplies the one-second heartbeat and
three-second continuity/cleanup protocol. There is no separate egress lease.
Cancellation denies packet writes as well as new admissions. A queued TAP write
rechecks ownership while holding the stack lock through its nonblocking syscall.

Policy installation freezes readiness, joins pending admissions and old
forwarders, installs the new immutable policy and publishes its revision only
when the replacement forwarding owner is ready. Shutdown closes TAP ownership
and joins namespace and flow cleanup. Unproven cleanup cannot produce a successful
STOPPED acknowledgement. Discarded admissions close their one-shot application
streams before joining guard cleanup.

The interceptor returns `Result<Result<()>>`: the outer result proves joined
forwarding cleanup; the inner result preserves the execution outcome. Authority
revocation denies forwarding but is not itself a failure to stop resources.
The engine requires the outer proof before acknowledging STOPPED, and separately
joins namespace ownership. Failed guard cleanup, task joins, source draining, or
shutdown deadlines remain unproven, including failures observed before final
draining. They cannot release runtime ownership or private images.

## Verification boundary

Packet tests cover source/endpoint binding, IPv4 fragmentation flags, ARP/NDP
and modified EUI-64 derivation. DNS tests exercise canonical policy boundaries,
rebinding, revocation, bounded state and preservation of both address-family
grants across sequential A/AAAA questions in either order.

A live Linux smoke run used the actual helper, two TAP endpoints, this engine,
real SessionGuards admitted from a mutual-TLS fixture and real host TCP/UDP echo
sockets. It transferred 262,177 TCP bytes per address family with backpressure and
half-close, preserved empty and 1,401-byte UDP datagrams across two peers per
family and observed exactly six admissions. The rebuilt engine also joined an
audited control-plane restrictive revision without changing its runtime generation;
all four guest UDP peers were denied afterward while the root guard remained live.
STOPPED joined the engine's namespace, TAP and forwarding ownership.
Aborting the packet owner also denied existing UDP and new IPv4/IPv6 TCP while
the separate echo services and runtime root stayed live. The lost owner reported
neither stale readiness nor a fabricated joined STOPPED acknowledgement.
A live saturation probe staged 80 tuples with retransmitted and competing SYNs.
Exactly 64 pending admissions were retained; their replies acknowledged the
original sequence numbers. Spoofed source IP/MAC, IPv4/IPv6 fragments and routed
ICMP produced no admission. This probe exposed the passive-reset listener race
above and passed after one-shot listener retirement.
A second live run held both established TCP sessions idle for 35 seconds before
the same transfers; fresh authority kept them usable.
A current standalone control-plane smoke exercised production policy publication
and the Auth router's GET/PUT handlers with a possession-backed TLS owner. It
observed old-grant revocation, rejection of new stale grants, preserved runtime
lifetime, pending delivery across identical retries and joined cleanup. Its VM
backend intentionally lacks an engine ACK; this is not positive host-cutover proof.
That component proof does not substitute for production authority/application
integration or full Firecracker isolation qualification.

A UID-0 Firecracker smoke reproduced IPv4 grant eviction after an A/AAAA lookup.
After the cache fix, DNS-authorized TCP and UDP nonce echoes succeeded over both
address families, with healthy owned-endpoint controls before and after each
probe. Literal-IP flows without a DNS binding remained denied. A host-lease
rollover interrupted the wider rebinding scenario; these observations do not
claim a complete DNS matrix or full isolation qualification.
