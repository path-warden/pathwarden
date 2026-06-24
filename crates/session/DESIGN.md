# pw-session — Design

## Purpose
The session-recording interface used by the SSH and app services. Recording is optional and pluggable:
a service accepts any `Recorder`, writing session bytes as they flow and finalizing on close. The crate
ships two implementations — a no-op (recording disabled) and an in-memory buffer (for tests).

## Public API
- `pub trait Recorder: Send + Sync` (`#[async_trait]`):
  - `async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()>` — append `chunk` to the
    recording for `session_id`.
  - `async fn close(&self, session_id: &str) -> Result<()>` — finalize the recording.
- `pub struct NoopRecorder;` — implements `Recorder`; both methods return `Ok(())` and discard input.
- `pub struct BufferRecorder` (`Default`):
  - `BufferRecorder::new() -> Self`.
  - `recorded(&self, session_id: &str) -> Vec<u8>` — the accumulated bytes (empty if unknown).
  - `was_closed(&self, session_id: &str) -> bool` — whether `close` was called for the id.

## Architecture & Implementation
`Recorder` is the single abstraction; services hold a `Box<dyn Recorder>` (or `Arc`) and stream session
I/O through `write`, calling `close` at teardown. `session_id` keys each independent recording, so one
recorder instance can serve many concurrent sessions.

`NoopRecorder` is a zero-cost stub: `write` and `close` ignore their arguments and return `Ok(())`. It
is the default when recording is turned off, so service code need not branch on an `Option`.

`BufferRecorder` holds:
- `sessions: Mutex<HashMap<String, Vec<u8>>>` — per-session byte buffers.
- `closed: Mutex<Vec<String>>` — ids that have been closed.

`write` locks `sessions`, gets-or-inserts the entry for `session_id`, and `extend_from_slice`s the
chunk — so repeated writes concatenate in order. `close` locks `closed` and pushes the id (it does not
clear the buffer, so recorded bytes remain inspectable after close). The inspection helpers
(`recorded`, `was_closed`) take the corresponding lock and clone/scan. `parking_lot::Mutex` is used for
cheap synchronous locking inside the otherwise-async methods.

## Key Design Decisions & Rationale
- **Trait-based, optional recording**: services depend only on `Recorder`, so recording backends can be
  swapped (disk, object store, no-op) without touching service code, and the default-off path stays
  allocation-free via `NoopRecorder` rather than `Option<Recorder>` branching everywhere.
- **In-memory `BufferRecorder` for tests**: lets the SSH/app crates assert exactly what bytes a session
  produced and that it was finalized, with no external storage.
- **`parking_lot::Mutex` over async lock**: the critical sections are tiny (buffer append / id push),
  so a synchronous mutex is simpler and faster than an async one.
- **Buffer retained after `close`**: keeps recorded bytes inspectable post-finalization, which the
  tests rely on.
- **`#![forbid(unsafe_code)]`, `deny(unwrap/expect/panic)`**.

## Dependencies
- Internal: `pw-errs` (`Result`).
- External: `async-trait` (the `Recorder` trait), `parking_lot` (`Mutex` for `BufferRecorder`). Dev:
  `tokio` (async tests). Note: this crate does not depend on `pw-backend`.

## Testing
Inline tests: `BufferRecorder` accumulates two writes into the expected concatenated bytes, reports
not-closed before `close` and closed after; `NoopRecorder` is inert — `write` and `close` both succeed
and record nothing.
