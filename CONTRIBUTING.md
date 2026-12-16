# Contributing to PathWarden

Thanks for your interest in PathWarden. This document explains how to contribute and the one legal
step every external contribution requires: signing a **Contributor License Agreement (CLA)**.

## A note on the license

PathWarden is **fair source**, released under the [Functional Source License, Version 1.1, Apache 2.0
Future License](./LICENSE) (`FSL-1.1-ALv2`) — source-available, converting to Apache-2.0 two years after
each release. It is **not** an OSI-approved "open source" license; please describe it as *fair source* or
*source-available*, never as bare "open source."

## Why a CLA

PathWarden is maintained by a single vendor that also operates a hosted service (PathWarden Cloud) and
offers commercial terms. To do that over code you contribute — and to make the FSL→Apache-2.0 future
grant on your contribution legally sound — we need you to grant us a broad, sublicensable license to
your contribution. Without that grant we would lose the ability to relicense or commercially operate
contributed code. The CLA is a **license grant, not a copyright assignment**: you keep your copyright;
you license it to us (and, through the FSL, to everyone).

Two forms, modeled on the Apache Software Foundation CLAs:

- **[Individual CLA](./CLA/INDIVIDUAL.md)** — sign this if you contribute on your own behalf.
- **[Corporate CLA](./CLA/CORPORATE.md)** — have your employer sign this if you contribute as part of
  your job or your employer has rights to your work; it authorizes named employees to contribute.

### How to sign

1. Read the applicable CLA above.
2. On your **first** pull request, state in a comment: *"I have read the PathWarden CLA and I agree to
   it,"* using the name and email that match your commits. A maintainer records your agreement; a CLA
   check will be automated (e.g. CLA-assistant) when the repository is public. Corporate CLAs are signed
   once by an authorized signer and list the covered employees.
3. Sign off every commit with the [Developer Certificate of Origin](https://developercertificate.org/)
   by committing with `git commit -s`, which appends a `Signed-off-by:` line. The DCO certifies you have
   the right to submit the work; the CLA grants us the license to use it. Both are required.

## Development workflow

- **Discuss first for anything non-trivial.** Open an issue describing the change before large PRs.
- **Match the surrounding code.** Follow existing naming, structure, and comment density.
- **Test-driven.** New behavior lands with tests. Keep changes scoped to one concern per PR.

## Quality gates (must be green before review)

PathWarden holds a strict gate; run it locally before opening a PR. Export the toolchain env first:

```bash
export RUSTUP_HOME=$HOME/.rustup CARGO_HOME=$HOME/.cargo
scripts/ci.sh
```

`ci.sh` runs the full gate. The load-bearing checks:

- `cargo clippy --workspace --all-targets -- -D warnings` — **zero** warnings.
- `bash scripts/check-no-panic.sh` — **no** `.unwrap()`, `.expect()`, or `panic!` outside `#[cfg(test)]`.
  Crate roots carry `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` and
  `#![forbid(unsafe_code)]`; test modules opt back in with
  `#[allow(clippy::unwrap_used, clippy::expect_used)]`.
- `cargo test --workspace` — green.
- `cargo deny check` and `cargo audit` — no new advisories, bans, or disallowed licenses. New
  dependencies must carry a permissive license already on the `deny.toml` allow-list, with a rationale
  in the PR.

Errors use the crate `Result`/`Error` types — never `unwrap`/`expect`/`panic!` in non-test code.

## Reporting security issues

Do **not** open a public issue for vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md) — report
privately through GitHub's "Report a vulnerability" flow. See [`docs/identity-governance-and-security/security/threat-model.md`](docs/identity-governance-and-security/security/threat-model.md)
for the current v1.0 security assessment.

## License of your contributions

Except as granted in the CLA, your contributions are provided under the same `FSL-1.1-ALv2` terms as
the rest of PathWarden (inbound = outbound), including the Apache-2.0 future grant.
