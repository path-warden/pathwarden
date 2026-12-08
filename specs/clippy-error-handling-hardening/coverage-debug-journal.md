# Debug journal — branch coverage export SIGSEGV — started 2026-07-15

## Ground truth

- Working tree: current dirty Pathwarden implementation tree used by the Task 18 coverage runner.
- Environment: macOS arm64; cargo-llvm-cov 0.8.7; nightly-2026-07-15
  (`rustc 1.99.0-nightly (da80ed070 2026-07-14)`) with `llvm-tools-preview`.
- Primary reproduction: `bash scripts/run-coverage.sh`.
- Reduced reproduction: branch-instrument and test `pw-backend`, then export JSON for its single
  test object.
- Failure signature: `llvm-cov export` exits on SIGSEGV in
  `llvm::coverage::CoverageMapping::getInstantiationGroups`.

## Hypotheses and experiments

| ID | Hypothesis | Discriminating experiment | Result | Verdict |
|---|---|---|---|---|
| H1 | The workspace object count exhausts or corrupts the exporter. | Export one instrumented object at a time. | `pw-errs` exports, while `pw-backend` and `pathward` each reproduce the same SIGSEGV alone. | Eliminated. |
| H2 | JSON summary generation is defective. | Export the same branch profile as LCOV. | LCOV terminates in the same function. | Eliminated as a format-specific cause. |
| H3 | The newest nightly's LLVM introduced the defect. | Clean-build and export `pw-backend` with nightly-2026-05-25 (`rustc 1.98.0-nightly`). | Same SIGSEGV and stack location. | Eliminated as a regression unique to nightly-2026-07-15. |
| H4 | Rust's unstable branch coverage mapping triggers the exporter defect. | Clean-build and export the same `pw-backend` tests without `--branch`. | Export succeeds; line coverage is 96.04743083003953%, branch totals are absent/zero as expected. | Confirmed by the available experiments. |

## Conclusion

The tests execute successfully, but branch-instrumented coverage mappings emitted for some Rust
objects cause LLVM's report preparation to dereference invalid instantiation-group state on this
platform. The problem is independent of workspace size, output format, and the two tested nightly
versions. Because Requirement 6 requires both line and branch coverage, the runner and ratchet stay
fail-closed: line-only output cannot become the baseline. A future compiler/LLVM pair must pass the
reduced `pw-backend` export before the full workspace collection is retried.
