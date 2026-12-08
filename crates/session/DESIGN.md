# pw-session — Design

## Purpose

Shared live-session ownership and recording contracts for access services. `SessionGuard` binds authenticated source authority to the complete lifetime of its transport, work, and cleanup. Recording is a separate pluggable concern.

## Guard and runtime

`SessionRuntime::new(backend)` owns local monitors, protocol drivers, and cleanup tasks. `SessionRuntime::forwarded()` has no local admission backend and follows authority only through an authenticated forwarded channel. Serving instances must stop and join connection producers before awaiting `shutdown`; producers must not spawn new work afterward. Dropping a runtime cancels dependent guards, but does not replace awaited shutdown.

`SessionGuard::admit` takes an immutable possession-derived `AuthContext`, current admission checks, and an expiry bound. It enrolls the session against the backend's positioned authority state before work begins. The guard owns its monitor and accepts owned work through `run_until_cancelled`, not borrowed sockets that could escape cancellation. Protocol resources and subordinate tasks attach joined cleanup futures.
If positioned-monitor setup fails after enrollment, admission retains a runtime-owned stopped
acknowledgement task before awaiting cleanup. Cancelling the admitting future cannot abandon
that owner. A replay-fault regression verifies that a subsequent audited lock can finish.

Authority heartbeats run at one-second intervals; the three-second continuity deadline detects
dead peers, never leases cached authority. Explicit monitor loss, closure, replacement or read
failure cancels immediately. Source expiry, authority invalidation and runtime shutdown cancel
live use. Typed stop reasons are retained independently of protocol close messages.

A `Present` predicate survives a live `Put` to its key; deletion or expiry revokes
it. Host lease renewal therefore preserves presence-based lifetime guards without
weakening revision-bound host identity fencing. A `Revision` predicate still
invalidates on any replacement, even when the new row's bytes are identical.

`restrict_to` preserves source binding and subject while narrowing context/expiry. `require_authority` combines a parent source with dependent local authority without creating independently acknowledgeable ownership of a shared transport.

## Stop acknowledgement ordering

Stopping cancels the guard, aborts and joins owned work and monitoring, and awaits every physical cleanup. Only successful cleanup permits dependent authorities to finish, followed by the guard's durable stopped acknowledgement and any remote acknowledgement.

Dependent guards hold a cleanup prerequisite receiver. The parent releases its sender only after physical cleanup succeeds. This ordering survives cancellation and `Drop`: a failed or timed-out parent cleanup closes the prerequisite rather than permitting a dependent guard's fallback reaper to acknowledge success. Nested dependencies preserve the same ordering.

Cleanup is bounded. Failure means stopping/fencing is unproven, not that the lock can be rolled back or reported successful. The administrative lock workflow remains responsible for returning an incomplete result while its durable lock remains committed.

## Forwarded ownership protocol

`forwarded::relay` runs the source-side bridge under a local guard. Its opening future must return a channel after the authenticated client-certificate header is sent. No remote work may begin before versioned `START` admission.

`forwarded::serve` consumes an opaque `pw_identity::forwarded::ForwardedChannel`. Identity and control bytes therefore belong to the same authenticated proxy transport. It installs remote monitoring before invoking the service callback with a parent guard and owned byte stream.

Data uses bounded frames distinct from `START`, `READY`, `CHALLENGE`, `FRESH`, `STOP`, and `STOPPED` control frames. A freshness challenge must be answered with an authority watermark observed after the source received it; delayed buffered heartbeats cannot renew authority. The receiver measures the three-second lease from challenge send time. `STOPPED` is emitted only after the remote guard joins work and every protocol cleanup. Source cleanup waits for that proof before acknowledging its durable enrollment; EOF alone is not stopped proof.

Version 5 `START` carries a typed application, SSH, Kubernetes, or pathway-egress request. Application assertions are allowed only for the application protocol; each destination rejects unsupported protocol/resource combinations before opening its target. A federation leaf accepts application requests without a root assertion, reissues locally, and obtains any HTTP assertion from its own Auth service. Version mismatches fail admission; peers must be upgraded together.

Each direction starts with 32 KiB of data credit. `ForwardedStream` returns `CREDIT` only when the application consumes bytes; frames exceeding available credit are rejected. Thus every accepted data frame fits the bounded duplex buffer immediately, leaving the protocol driver free to process authority challenges while both applications are backpressured. Outbound data is prioritized only within that finite window, preventing an incoming-data flood from starving the other direction. `END` half-closes one direction without revoking the guard or discarding the opposite response. The regression stalls both readers beyond the authority lease, then verifies fresh authority, complete directional data, half-close, and joined stop.

The cleanup owner retains the execution auditor through the remote `STOPPED` acknowledgement, including admission failures that drop the guard without running work. Closing that auditor before cleanup completes would disconnect the protocol and strand the source's durable enrollment. The public two-cluster application regression proves subsequent root and leaf locks can complete after denied admissions.

## Recording

`Recorder` supplies `start`, `write`, `resize`, `close`, and `close_with`. `SessionMeta`, `SessionKind`, and `CloseReason` carry replay-relevant lifecycle facts. Lifecycle methods retain defaults for minimal byte recorders. `NoopRecorder` explicitly disables recording; `BufferRecorder` retains bytes and lifecycle events for tests. Durable recording policy belongs to the recording implementation and service integration, not the authority monitor.

## Verification

Real mutual-TLS fixtures provide guard contexts. Tests cover cross-replica locks waiting for actual stream cleanup, monitor failure, source safety cutoff, and backend failure. Dependent-authority regressions prove that an administrative lock cannot succeed while the shared transport remains owned, and that failed cleanup leaves the lock committed with an error rather than a false acknowledgement.
