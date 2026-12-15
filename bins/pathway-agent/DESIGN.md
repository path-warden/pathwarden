# pathway-agent — Design

## Purpose

The in-VM access agent dials the proxy over tunnel mTLS using its delegated `pathway/<id>` identity. It exposes no inbound listener. Proxy-opened user channels carry authenticated source identity and guarded revocation framing before the inner SSH exchange.

## Configuration

| Flag | Environment | Default |
| --- | --- | --- |
| `--record` | `PATHWAY_AGENT_RECORD` | `false` |

`RUST_LOG` controls tracing. Identity and proxy configuration come only from the finite MMDSv2
capsule; certificate paths and proxy-address overrides are not accepted. Startup requires the
kernel arguments `pathwarden.bootstrap_sha256`, `pathwarden.pathway_id`, and
`pathwarden.generation`. MMDS requests disable proxies and redirects and have bounded bodies
and deadlines.

Before dialing, the agent verifies the canonical capsule digest, signed leaf and TLS trust view,
CA pin, exact pathway audience/generation, expiry, proxy address/SNI, and non-renewable delegated
identity constraints. It exclusively creates the private `/run/pathway-agent/bootstrap-consumed`
marker; replay and symlink substitution fail closed. Bounded raw capsule/token buffers are
zeroizing from allocation, including error paths; the PEM private key moves into a zeroizing
owner without an extra clone. The host clears MMDS only after source proof of authenticated guest
registration. SSH trust comes from the authenticated finite trust-recovery path, not an optional
local CA file.

## Serving ownership

Startup creates plain `AgentConfig`: SSH CA keys, recording choice, target, and one user-facing SSH host key. The host key is stable across reconnects during that process lifetime. Configuration is not a handler and owns no idle session runtime.

`serve_loop` uses the shared reconnect policy. Each `dial_and_serve` verifies the proxy's TLS identity using the configured roots and SNI, then constructs a fresh `PathwaySshHandler` and `SessionRuntime::forwarded`. A runtime from a closed connection is never reused for a reconnect.

`pw_identity::forwarded::establish` consumes the authenticated TLS stream, verifies the proxy role, and owns the inner relay connection and channel tasks. Its per-connection tunnel key is distinct from the stable user-facing SSH host key.

## User channel lifecycle

`PathwaySshHandler` implements `ForwardedHandler`, not the raw tunnel handler interface. The opaque channel binds its verified source context and bytes to the same proxy connection. The handler installs `pw_session::forwarded::serve`, which requires fresh source admission before invoking SSH.

`serve_ssh_session_with_parent` then authenticates the actual user's inner SSH certificate and key possession, preserving the parent source binding and narrowing expiry. The pathway agent explicitly threads `OsIdentityResolver::isolated_guest`: namespace-local guest root is permitted only by that policy, while principal authorization, account/home/shell/group validation, and the mandatory launch audit remain unchanged. The host-default resolver still denies root. The parent guard owns the SSH driver, PTY/command work, and joined cleanup. Remote `STOPPED` is emitted only after those resources stop; an inner session cannot outlive its own certificate because the outer TLS credential remains valid.

Handler shutdown awaits its runtime. Cancellation and connection loss therefore terminate owned user work rather than leaving detached sessions behind.

## Recording

With recording enabled, the established relay opens an auxiliary channel and installs `ForwardingRecorder`. Failure to establish that channel closes the relay attempt. User channels arriving without a usable recorder fail closed; they do not silently switch to `NoopRecorder`. Recording-disabled sessions explicitly use `NoopRecorder`.

Recording is integrated with the SSH service's lifecycle interface. The obsolete encrypted-byte `RecordingStream`, unbounded background tee, and in-memory production fallback are not used.

## Verification boundaries

The binary is checked with the actual SSH and forwarded-session APIs. Identity tests exercise real proxy-role mTLS and certificate-header verification. SSH tests exercise real certificate authentication, parent-context expiry, and live process cleanup. Proxy integration tests exercise routing over authenticated guarded channels. These component checks do not claim a booted guest VM or production OS privilege isolation; those require the separate runtime qualification work.
