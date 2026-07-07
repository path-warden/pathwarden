---
schema_version: 1
id: OKF-GG8HGZYMT2FK
type: requirement
---

# Requirements Document

## Problem

PathWarden defines a session-recording contract (`pw-session`'s `Recorder` trait) but ships only
`NoopRecorder` and the in-memory test-only `BufferRecorder`. The only production consumer is
`pathway-agent`, which tees outbound session bytes through the recorder into nothing durable. The SSH
access service records nothing, and there is no way for an operator or auditor to list or replay a past
session. Session recording with playback is table stakes for the compliance-driven buyer this product
targets (and is shipped by Teleport, Warpgate, JumpServer, and Hoop.dev): an operator must be able to
answer an auditor's "show me what happened in that session" with a replayable recording, not a log line.

This spec makes session recording durable and reviewable: session byte streams (SSH exec/PTY sessions
and Pathway agent sessions) are captured with timing information, persisted through the existing
`Backend` storage abstraction so they survive process restarts on every supported durable backend
(SQLite, Postgres), governed by RBAC and retention policy, and replayable in the web console with
terminal-accurate playback.

### Priority tiers

- **Must-have (P0):** Requirement 1 (durable storage), Requirement 2 (timing-faithful format),
  Requirement 3 (SSH recording), Requirement 5 (metadata index), Requirement 6 (failure policy),
  Requirement 7 (web playback), Requirement 8 (RBAC), Requirement 10 (enablement configuration).
- **Should-have (P1):** Requirement 4 (Pathway session unification — the recorder seam already exists
  in `pathway-agent`, so cost is low) and Requirement 9 (retention — strongly recommended for the
  compliance story; the multi-instance sweep coordination may be simplified if design cost is high).
- **Nice-to-have (P2, defer unless cheap):** tamper-evident hash chaining of chunks, per-role recording
  enablement, and client-input (keystroke) capture as a separate stream. These have no requirements below.

### Out of scope

Video/RDP recording, app-service HTTP body capture (request metadata is already audited), recording of
raw TCP app forwarding, and data masking.

## Requirements

### Requirement 1 — Durable recording storage (P0)

#### User Story: As a platform operator, I want session recordings persisted through the configured storage backend, so that recordings survive service restarts and are available on every deployment topology I already run.

#### Acceptance Criteria

[REQ-001] WHEN a recorded session emits bytes THEN the system SHALL append them to durable storage via the `Backend` abstraction, associated with the session ID.
[REQ-002] WHEN the recording service restarts after a crash mid-session THEN all chunks flushed before the crash SHALL remain readable and replayable as a partial recording.
[REQ-003] WHEN recordings are written on the SQLite or Postgres backend THEN a fresh handle to the same backend SHALL read back the identical byte sequence (round-trip integrity).
[REQ-004] WHEN a single session's transcript exceeds a configurable maximum size THEN the system SHALL stop appending, mark the recording as truncated, and emit an audit event, and SHALL NOT terminate the live session for this reason.
[REQ-005] IF the store rejects a write mid-session THEN the recorder SHALL follow the configured failure policy (Requirement 6) and SHALL NOT panic or silently drop the error.

### Requirement 2 — Timing-faithful capture format (P0)

#### User Story: As a security auditor, I want recordings to preserve output timing, so that playback reflects what the user actually saw, in the order and pace they saw it.

#### Acceptance Criteria

[REQ-006] WHEN session bytes are recorded THEN each stored chunk SHALL carry a monotonic time offset from session start with at least millisecond precision.
[REQ-007] WHEN a recording is replayed THEN the output SHALL reproduce the original byte order exactly, and the player SHALL be able to reproduce inter-chunk delays from the stored offsets.
[REQ-008] WHEN a PTY session starts THEN the recording SHALL capture the initial terminal dimensions, and WHEN the terminal is resized THEN the recording SHALL capture the resize event with its time offset, so that playback renders at correct geometry.
[REQ-009] WHEN a recording is finalized THEN it SHALL include a close marker distinguishing "session ended normally" from "recording ended without close" (crash or interruption).

### Requirement 3 — Recording of SSH sessions (P0)

#### User Story: As a compliance-driven customer, I want interactive and exec SSH sessions recorded, so that privileged access to my servers is reviewable.

#### Acceptance Criteria

[REQ-010] WHEN recording is enabled and a user opens an interactive SSH (PTY) session through PathWarden THEN the system SHALL record the server-to-client output stream for the full session lifetime.
[REQ-011] WHEN recording is enabled and a user runs an SSH exec command THEN the system SHALL record the command line and the command's output.
[REQ-012] WHEN an SSH session ends (normally or by lock-triggered teardown) THEN the system SHALL finalize the recording and emit an audit event referencing the session ID and recording.
[REQ-013] WHEN recording is disabled by configuration THEN SSH sessions SHALL proceed exactly as today with the no-op recorder and no storage writes.

### Requirement 4 — Recording of Pathway sessions (P1)

#### User Story: As a platform operator, I want Pathway (ephemeral compute) sessions recorded through the same pipeline, so that all interactive access is auditable uniformly.

#### Acceptance Criteria

[REQ-014] WHEN recording is enabled and a pathway-agent session runs THEN its transcript SHALL be persisted through the same durable recorder and format as SSH sessions, replacing the current buffer/noop wiring.
[REQ-015] WHEN pathway and SSH recordings are listed THEN both SHALL appear in the same recording index, distinguished by session kind.

### Requirement 5 — Session metadata index (P0)

#### User Story: As a security reviewer, I want to find a recording by who/what/when, so that I don't have to know a session ID in advance.

#### Acceptance Criteria

[REQ-016] WHEN a recording starts THEN the system SHALL persist an index record containing: session ID, session kind (ssh-pty, ssh-exec, pathway), user identity, target resource, start time, and recording state (active, closed, truncated, interrupted).
[REQ-017] WHEN a recording is finalized THEN the index record SHALL be updated with end time and total size.
[REQ-018] WHEN a reviewer lists recordings THEN the system SHALL support filtering by user, target, session kind, and time range, with pagination consistent with existing audit search behavior.
[REQ-019] WHEN a session produced no recorded bytes THEN the index record SHALL still exist and state that fact (an empty recording, not a missing one).

### Requirement 6 — Recording failure policy (P0)

#### User Story: As a security-conscious operator, I want to choose what happens when recording fails mid-session, so that I can trade session availability against audit completeness according to my compliance posture.

#### Acceptance Criteria

[REQ-020] WHEN the failure policy is `best-effort` (the default) and a recording write fails THEN the session SHALL continue, the recording SHALL be marked interrupted, and the system SHALL emit an audit event describing the failure.
[REQ-021] WHEN the failure policy is `strict` and a recording write fails THEN the system SHALL terminate the affected session and emit an audit event stating the session was ended because recording could not continue.
[REQ-022] IF the recorder cannot create the recording at session start under the `strict` policy THEN the session SHALL be refused before any user I/O flows.
[REQ-023] WHEN the failure policy is set in configuration THEN it SHALL be validated at startup and invalid values SHALL fail startup with a clear error (fail-closed on misconfiguration).

### Requirement 7 — Web playback (P0)

#### User Story: As an administrator or auditor, I want to replay a recorded session in the web console, so that I can review exactly what happened without extra tooling.

#### Acceptance Criteria

[REQ-024] WHEN an authorized user opens the recordings page in the console THEN the system SHALL show the recording index (Requirement 5) with its filters.
[REQ-025] WHEN an authorized user opens a recording THEN the console SHALL render terminal playback with play/pause, a seek bar, elapsed/total time, and playback-speed selection (at least 1x/2x/4x).
[REQ-026] WHEN a recording is partial (interrupted or truncated) THEN the player SHALL play the available content and clearly label the recording's state.
[REQ-027] WHEN playback of a large recording starts THEN the console SHALL begin playing without requiring the full transcript to be downloaded first (chunked or streamed retrieval).
[REQ-028] WHEN an authorized user requests export THEN the system SHALL provide the recording as a downloadable file in a documented format suitable for offline replay.

### Requirement 8 — Access control on recordings (P0)

#### User Story: As a platform operator, I want recording access governed by RBAC, so that session transcripts (which may contain secrets) are only visible to explicitly authorized roles.

#### Acceptance Criteria

[REQ-029] WHEN a user without the recording-read permission requests the recording list, a recording's content, or an export THEN the system SHALL deny the request (fail-closed) and audit the denial.
[REQ-030] WHEN a user with the recording-read permission accesses a recording THEN the system SHALL emit an audit event recording who viewed which recording and when.
[REQ-031] WHEN RBAC roles are evaluated THEN recording read access SHALL be a distinct permission, not implied by general resource access or by the ability to create sessions.
[REQ-032] WHEN no role grants recording access THEN default deny SHALL apply, consistent with the platform's fail-closed authorization model.

### Requirement 9 — Retention (P1)

#### User Story: As a compliance-driven customer, I want recordings retained for a configurable period and then removed, so that I can meet both my audit-retention and data-minimization obligations.

#### Acceptance Criteria

[REQ-033] WHEN a retention period is configured THEN the system SHALL delete recordings (chunks and index entries) whose end time is older than the period, via a periodic background sweep.
[REQ-034] WHEN a recording is deleted by retention THEN the system SHALL emit an audit event identifying the deleted recording.
[REQ-035] IF no retention period is configured THEN recordings SHALL be kept indefinitely and this default SHALL be documented in the configuration reference.
[REQ-036] WHEN multiple service instances run against the shared Postgres backend THEN retention sweeping SHALL NOT double-delete or race destructively across instances.

### Requirement 10 — Recording enablement configuration (P0)

#### User Story: As a platform operator, I want a clear switch for recording, so that I can adopt it deliberately and roll it out without surprises.

#### Acceptance Criteria

[REQ-037] WHEN recording is not configured THEN behavior SHALL be identical to today: no recording, no storage writes, and no new failure modes.
[REQ-038] WHEN recording is enabled in configuration THEN both SSH and Pathway session recording SHALL activate without further per-service settings (a single switch); per-role recording control is deferred as a P2 item.
[REQ-039] WHEN configuration is loaded THEN recording settings (enabled flag, failure policy, retention period, maximum recording size) SHALL be validated with errors that name the offending field.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

