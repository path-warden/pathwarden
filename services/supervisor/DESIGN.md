# supervisor — Design

## Purpose
The supervisor is the process-level lifecycle manager. It starts a set of registered long-running
components concurrently, blocks until either a shared shutdown signal fires or any component exits,
then cancels all components and drains them within a bounded timeout. It is the glue that lets the
binary run the proxy, auth, debug, and other services together under a single SIGINT/SIGTERM-driven
shutdown, with no service aware of any other.

## Public API
Defined in `src/lib.rs`.

### `Service` trait
```rust
#[async_trait]
pub trait Service: Send + Sync + 'static {
    fn name(&self) -> &str;                                  // stable name for logging
    async fn run(&self, shutdown: CancellationToken) -> Result<()>; // run until cancelled
}
```
A `Service` is any component that runs until its `CancellationToken` is cancelled, or returns early
on a fatal error. The contract: cooperative shutdown via the token; no service references another.

### `Supervisor` (lifecycle manager)
- `Supervisor::new()` / `Supervisor::default()` — empty supervisor with a 30s shutdown timeout
  (`DEFAULT_SHUTDOWN_TIMEOUT`).
- `with_shutdown_timeout(Duration) -> Self` — builder override of the drain timeout.
- `register(Box<dyn Service>)` — add a service before running.
- `async run(self, shutdown: CancellationToken) -> Result<()>` — start everything, supervise, and
  drain. Consumes `self`.

## Architecture & Implementation
`run()` spawns every registered service onto a `tokio::task::JoinSet`, each task receiving a clone of
the shared `CancellationToken` and returning `(name, Result<()>)`. The supervisor then enters a
`tokio::select!` that completes on whichever happens first:
- the shutdown token is cancelled (logs "shutdown requested"), or
- any service task finishes (`join_next`) — its outcome is logged (error / clean exit / panic), and
  the supervisor cancels the token so the remaining services begin stopping.

After the select, `shutdown.cancel()` is called unconditionally (idempotent) to guarantee all
services have been signalled. The supervisor then drains the remaining `JoinSet` inside a
`tokio::time::timeout(self.shutdown_timeout, …)`. If the drain completes in time, shutdown is clean;
if the timeout elapses, it logs a warning and calls `set.shutdown().await` to abort the stragglers.

Key properties:
- **Concurrent start:** all services start in parallel; ordering is not assumed.
- **Fail-fast:** any service returning (error or clean exit) triggers global shutdown — there is no
  per-service restart; the binary as a whole stops.
- **Bounded drain (~30s default):** graceful stop is given a deadline, after which tasks are aborted
  so the process cannot hang on a stuck service.

## Key Design Decisions & Rationale
- **Single shared `CancellationToken` for cooperative shutdown.** One signal fans out to all
  services; the binary wires it to SIGINT/SIGTERM. Cooperative (not abort-first) so services can
  flush/close cleanly.
- **Any exit triggers full shutdown.** A failed or unexpectedly-exited service should not leave a
  half-running process; the whole unit goes down so an external supervisor (systemd, k8s) can
  restart it cleanly. No internal restart logic keeps the manager simple and predictable.
- **Bounded drain with abort fallback.** Guarantees the process eventually exits even if a service
  ignores cancellation, trading a hard 30s ceiling for liveness.
- **No inter-service coupling.** Services only know their own token; the supervisor knows only the
  `Service` trait, keeping components independently testable and composable.

## Dependencies
Internal: `pw-errs` (the shared `Result`/`Error`).
External: `tokio` (`JoinSet`, `select!`, `time::timeout`), `tokio-util` (`CancellationToken`),
`async-trait` (async trait methods), `tracing` (lifecycle logging).

## Testing
Tests in `src/lib.rs` use two fake services: a `LoopService` that waits on the token and increments a
shared counter on clean stop, and a `FailFast` that returns an error immediately. They verify that
(1) cancelling the token stops all registered services cleanly (counter equals the number of
services), and (2) one service failing triggers shutdown of the others — `run()` returns on its own
and the long-running service is observed to have been cancelled.
