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
- `register_started(Box<dyn Service>)` — register an owner whose maintenance work already runs
  during construction; its `run` method supervises and joins that work.
- `shutdown_started()` — cancel and join those startup owners without starting listeners or other
  not-yet-started services. Used on configuration failure and successful inspection-only exits.
- `health()` — shared, secret-free ownership readiness. Terminal failure is sticky.
  `SupervisorHealth::request_shutdown` withdraws readiness before cancelling the shared token.
- `async run(self, shutdown: CancellationToken) -> Result<()>` — start everything, supervise, and
  drain. Consumes `self`.

## Architecture & Implementation
`run()` starts each registered owner in a `JoinSet`, tracks its stable name by task ID, and records
whether cancellation had happened when that owner returned. An error, panic, unexpected abort, or
successful return before cancellation is a causal failure, not a successful process exit.

On failure or requested shutdown, readiness is withdrawn before cancellation. Every remaining
owner is joined and its result inspected; cleanup errors cannot overwrite an earlier cause or
become a clean signal exit. The default drain deadline is 30 seconds. Exceeding it names the
remaining owners, aborts and joins them, and returns an error. Recoverable dependency retry belongs
inside the affected service, with its dependency readiness false, rather than in a process restart
loop.

Key properties:
- **Concurrent start:** all services start in parallel; ordering is not assumed.
- **Causal failure:** unexpected service completion makes ownership health terminal and reaches the
  binary's nonzero exit result, including failures discovered during cancellation.
- **Bounded drain (30s default):** deadline expiry is a named ownership failure, never silent success.

## Key Design Decisions & Rationale
- **Single shared `CancellationToken` for cooperative shutdown.** One signal fans out to all
  services; the binary wires it to SIGINT/SIGTERM. Cooperative (not abort-first) so services can
  flush/close cleanly.
- **Preserve the first cause.** Cancellation cannot normalize a child failure into success.
  Dependency outages recover inside their owner while readiness remains false; permanent identity
  rejection and malformed authority are not implicitly retried or rejoined.
- **Bounded drain with explicit abort failure.** A service ignoring cancellation cannot leave the
  process indefinitely waiting or claim a clean shutdown.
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
