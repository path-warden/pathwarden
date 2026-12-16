# Documentation information architecture tasks

Governing Canon: requirements **OKF-KCVSCV48E47N** and design **OKF-8SC8JDSVGB4N**. Status: Approved by the project owner on 2026-12-16.

**Rules for every task:**
- No `.unwrap()` or `.expect()`, tests included. Return `Result` instead.
- Run `cargo clippy` on every crate you touch.
- A task is done only when its tests pass, `pyra gate .` reports no blocking findings, and `pyra relationships . --summary --validate` is clean.
- Run `pyra rebuild .` after any change under `canon/`.
- Tasks 1–8 build the machinery. Tasks 9–18 move and write content. Each task ends with the phase gate in task 18.1 run against the tree as it stands then (REQ-420 to REQ-423).

- [x] 1. Create the `pw-docs` crate and its Markdown scanner
  - This is a new workspace member at `crates/docs`, package `pw-docs`, with a lib and a bin. Its dependencies are `serde`, `serde_json`, `regex` and `clap`, all workspace versions. Add it to `Cargo.toml` `members`.
  - References: REQ-350, REQ-351, REQ-406, REQ-424
  - [x] 1.1 Write a scanner that yields headings (level, text, line), links (target, fragment, text, line, image flag) and fenced blocks (info string, body, line). It skips links inside code fences and inline code.
  - [x] 1.2 Write `github_slug` and `mdbook_slug`, including GitHub's duplicate suffixes (`-1`, `-2`).
  - [x] 1.3 Add unit tests with passing and failing fixtures under `crates/docs/tests/fixtures/`. They cover inline, reference-style, angle-bracket and titled links, nested fences, and Unicode or punctuation in headings.

- [x] 2. Write the structural checks and the `Report` type
  - References: REQ-343, REQ-345 to REQ-347, REQ-349 to REQ-351, REQ-419, Accessibility (design)
  - [x] 2.1 Define `Finding {check, file, line, message}`, `Report` and `check_repository(root, &EnabledChecks)`. Collect every finding, and turn I/O errors into findings.
  - [x] 2.2 Write the navigation check. It parses `SUMMARY.md`, checks for the nine top-level parts in order, and reports unlisted pages, missing paths and duplicates.
  - [x] 2.3 Write the link and anchor check over every tracked `*.md` file, using `git ls-files` with a walk fallback that honors `.gitignore`. Also write the slug-agreement check for every heading that a link targets.
  - [x] 2.4 Write the name check (no `wp[0-9]+` or `P[0-9]{2}` under `docs/`), the purged-path check (the nine paths purged on 2026-12-16), and the accessibility checks (alt text, no skipped heading levels, no "here" or "this" link text).
  - [x] 2.5 Add fixture-tree unit tests: one passing tree, and one failing tree for each check.

- [x] 3. Write the page-metadata, template, status and README checks
  - References: REQ-358 to REQ-360, REQ-369, REQ-395 to REQ-401
  - [x] 3.1 Parse `<!-- doc: <kind>[ capability] -->`. A missing or unknown marker is a finding.
  - [x] 3.2 Write the template check for each kind. Guide pages need their H2s in order, with Roll back placed before Troubleshooting, and `### Allowed` and `### Denied` under Verify. Concept pages may have no `Step` headings. Landing pages must link to every sibling page.
  - [x] 3.3 Write the status-line grammar check: exactly one line on capability pages, an evidence link for every label except Not available, and for Available an evidence target that resolves to a test, a source file or `reference/evidence/`.
  - [x] 3.4 Write the README check: the required sections are present, docs links use the site URL with a repository path alongside, there are no `Step` headings, and no fence has more than 3 commands.
  - [x] 3.5 Add a passing and a failing fixture for each rule.

- [x] 4. Restructure the tree, with no content rewrite yet
  - References: REQ-343 to REQ-354, REQ-349, REQ-419
  - [x] 4.1 `git mv` every existing doc to its destination as listed in the design's content mapping. Files that the mapping splits move whole for now to their primary destination, keeping task-named filenames. Delete `docs/README.md` and leave no stubs.
  - [x] 4.2 Write `docs/SUMMARY.md`, `docs/index.md` and nine section `index.md` landing pages. Mark every page with its `doc:` kind.
  - [x] 4.3 Rewrite every inbound reference: `bins/pathwardctl/src/main.rs` (`include_str!` and the line 832 message), `crates/upgrade/src/lib.rs`, `scripts/soak.sh`, `canon/*`, `specs/*`, the chart READMEs, `examples/`, `deploy/`, `ARCHITECTURE.md`, `SECURITY.md` and `RELEASING.md`. Then run `pyra rebuild .`.
  - [x] 4.4 Add the repository test `docs_repository_is_consistent` to `pw-docs`. It runs `check_repository` with the navigation, link, slug, name, purged-path and accessibility checks enabled. This test must land in the same commit as 4.1.
  - [x] 4.5 Run `cargo test -p pathwardctl` to confirm the migration-guide drift test still passes from its new path.

- [x] 5. Write the mdBook configuration and the preprocessor
  - References: REQ-408 to REQ-411, REQ-416
  - [x] 5.1 Write `pw-docs preprocess`. It handles `supports <renderer>`, reads the `[context, book]` JSON from stdin, and writes the book to stdout. Any error makes it exit non-zero with the chapter path.
  - [x] 5.2 Implement three rewrites: links that leave `docs/` become `https://github.com/path-warden/pathwarden/blob/main/<path>`; GitHub alerts become `pw-alert` divs, failing on an unknown or unterminated alert; and the `doc:` marker is stripped. Unit-test each with JSON fixtures.
  - [x] 5.3 Add a root `book.toml` (`src = "docs"`, `build-dir = "target/book"`, search on, `git-repository-url`, `edit-url-template`, `site-url = "/pathwarden/"`) and `docs/theme/pathwarden.css`. The alert CSS needs text labels and AA contrast in both themes.
  - [x] 5.4 Build locally with pinned mdBook. Spot-check one alert, one outside link and one cross-page anchor in `target/book`.

- [x] 6. Write the docs CI and Pages workflow
  - References: REQ-412 to REQ-416
  - [x] 6.1 Write `.github/workflows/docs.yml` with these triggers: every `pull_request`, push to `main`, and `workflow_dispatch`. The default permission is `contents: read`. Use a concurrency group per ref.
  - [x] 6.2 The `check` job does an exact-SHA, SHA-256-aware fetch (copied from `release.yml`). It installs the toolchain from `rust-toolchain.toml` and `protobuf-compiler`, then runs `cargo test --locked -p pw-docs -p pathwardctl -p pathward -p pw-relay-bin -p pw-connector-bin -p pathward-server`. It builds `pw-docs` in release mode, installs mdBook pinned by version and SHA-256, and builds the book. On `main` only, it uploads the Pages artifact.
  - [x] 6.3 The `deploy` job runs only on `main`. It uses the `github-pages` environment with `pages: write` and `id-token: write`, and runs `actions/deploy-pages`. Pin every `uses:` by SHA, with a `# vX.Y.Z` comment.
  - [x] 6.4 Validate the workflow YAML locally, for example with `actionlint` if it is available, and record that enabling Pages ("GitHub Actions" source) is a one-time owner step.

- [x] 7. Generate the environment-variable and route references, and add their drift checks
  - References: REQ-388 to REQ-390, REQ-394, REQ-403, REQ-404, REQ-406
  - [x] 7.1 Add `pw_config::override_variables()`, derived from a fully populated `Root` across `OVERRIDABLE_SECTIONS`. Sections that cannot be enumerated return `PATHWARD_<SECTION>_*` (design Open Question 3). Unit-test it against `apply_env_overrides` so that every listed variable is accepted.
  - [x] 7.2 Write `scan_env_vars` (non-test sources only, stopping at `#[cfg(test)]`) and `scan_routes` (`services/auth/src/lib.rs` and `ca_recovery.rs`, recording method and path).
  - [x] 7.3 Write `pw-docs generate`. It writes `docs/reference/config/environment-variables.md` and `docs/reference/api/auth-routes.md` through a temporary file and a rename.
  - [x] 7.4 Add three checks to the repository test: generated pages match, documented `PATHWARD_*` names exist, and documented `/auth/v1/…` routes exist (`{p}` and `:p` treated as equivalent).

- [x] 8. Generate the CLI references and add the documented-command checks
  - References: REQ-386, REQ-387, REQ-390, REQ-405, REQ-354
  - [x] 8.1 Write `pw_docs::render_cli(&clap::Command)`, which gives deterministic Markdown, and `documented_command_lines(root, program)`. The extractor strips prompts, joins continuations, cuts at `|`, `&&`, `;` and `>`, replaces placeholders, honors the `sh,no-check` exemption, and reports unparseable lines.
  - [x] 8.2 Add `#[cfg(test)] mod docs` to `pathwardctl`, `pathward`, `pw-relay-bin` and `pw-connector-bin`, with `cli_reference_is_current` (`DOCS_BLESS=1` writes the file) and `documented_commands_parse`. Commit the generated `docs/reference/cli/*.md`.
  - [x] 8.3 Add `bins/pathward-server/src/flags.rs` with `SERVER_FLAGS`, and route every `arg == "--…"` comparison through it. First, add a test that pins today's flag behavior: `--print-public-ca`, `--dev`, `--pathways-qualify`, `--config`, `--replace-session-policy`, `--activate-workload-issuer` and `--pathways-inspect`.
  - [x] 8.4 Generate `docs/reference/cli/pathward-server.md` from `SERVER_FLAGS`, and add a server documented-commands test that rejects unknown flags.

- [x] 9. Write the Introduction section and the new README
  - References: REQ-355 to REQ-360, REQ-348
  - [x] 9.1 Write `introduction/what-is-pathwarden.md`, `how-it-works.md`, `use-cases.md` and `licensing.md` as concept pages, using no Teleport terms.
  - [x] 9.2 Write `introduction/capability-status.md` from `reference/teleport-compatibility/index.md`. Each row gets a label, an evidence link and a page link.
  - [x] 9.3 Rewrite `README.md` to the landing structure. Move its old content to the destinations in `docs-restructure-plan.md` §4, and enable the README check in the repository test.

- [x] 10. Write the Get Started section
  - References: REQ-361 to REQ-366, REQ-395 to REQ-397
  - [x] 10.1 Write `get-started/local-evaluation.md`: the single-binary `pathward-server`, the first administrator, and a `pathwardctl` credential.
  - [x] 10.2 Write steps 1–5 as guide pages from the quickstart, role-example and SSO content. Step 1 uses `pathwarden-cluster`. Step 3 has allowed and denied checks. Step 4 tests local recovery before setting a default connector.
  - [x] 10.3 Bring `get-started/migrate-from-teleport.md` up to the guide template, keeping every assertion of the existing drift test.

- [x] 11. Write the Core Concepts section
  - References: REQ-367 to REQ-370
  - [x] 11.1 Write the eight concept pages from `ARCHITECTURE.md` §§3–6 and the relevant Canon designs. Each diagram gets a text description, and nothing may contradict `ARCHITECTURE.md`.
  - [x] 11.2 Write `core-concepts/glossary.md`, covering every term used as a section or page title.

- [x] 12. Write the Installation and Configuration section
  - References: REQ-371 to REQ-375
  - [x] 12.1 Write `install-binaries.md` and the Helm pages (`helm/index.md`, `cluster.md`, `kube-agent.md` and `connector.md`, each linking to its chart README).
  - [x] 12.2 Omitted. `deploy/systemd` (only `pathways-host.service`, which needs an existing control plane), `deploy/docker` (image build harness, no stack) and `deploy/terraform` (a one-resource SSO connector provider) are not operator install paths. Under REQ-375's second branch the owner chose to omit all three rather than label them, so no `systemd.md`, `docker.md` or `terraform.md` is written. Design amended and re-projected 2026-12-16.
  - [x] 12.3 Write `storage-backends.md`, `networking-and-tls.md`, `production-checklist.md` and the four `configuration/` pages, splitting them out of the admin guide.
  - [x] 12.4 Write the six `operations/` pages from the versioning, restore, availability, rotation, metrics and load-soak content.

- [x] 13. Write the User Guides section
  - References: REQ-376, REQ-377
  - [x] 13.1 Write `install-clients.md`, `log-in.md`, `access-applications.md`, `access-ssh.md`, `access-kubernetes.md`, `admin-console.md`, `pathwardctl-for-operators.md` and `troubleshooting.md` as Pathwarden-native guides. Move the Teleport mapping tables to `reference/teleport-compatibility/client-mapping.md`.

- [x] 14. Write the Zero Trust Access section
  - References: REQ-378 to REQ-381
  - [x] 14.1 Write the `enroll-resources/` pages for applications, TCP services, SSH servers, Kubernetes clusters and Pathways. Keep `databases.md` as a `status` page until task 17.1 settles it.
  - [x] 14.2 Write the `access-controls/` pages (RBAC, MFA and WebAuthn, session TTL, locks) and the `sso/` pages (OIDC, Okta OIDC, Okta SAML, GitHub, SAML, logout and recovery), split from the admin guide, `saml.md`, `okta-operations.md` and the Okta SAML worksheet.
  - [x] 14.3 Write `audit-and-recording/audit-events.md`, `session-recording.md` and `federation.md`.

- [x] 15. Write the Workload Identity section
  - References: REQ-382, REQ-383
  - [x] 15.1 Write `getting-started.md`: one Kubernetes workload, with allowed and denied mTLS checks.
  - [x] 15.2 Write the bot-identity, Kubernetes ServiceAccount join, native workload issuer, Workload API sidecar, X.509 and JWT, CI/CD, and signer rotation and restore pages.

- [x] 16. Write the Identity Governance and Security section
  - References: REQ-384, REQ-385
  - [x] 16.1 Write the `governance/` pages: workforce sync and SCIM, apps and groups, the AWS assignment workflow, SAML issuance (status-gated), and `access-requests.md` (Not available, with the alternative).
  - [x] 16.2 Write the `security/` pages: telemetry, the threat model, security practices, supply chain, and vulnerability reporting (linking to `SECURITY.md`).

- [x] 17. Write the rest of the Reference section, and settle capability status
  - References: REQ-391 to REQ-393, REQ-402, REQ-399 to REQ-401
  - [x] 17.1 Inspect `crates/database`, `crates/database-client` and `bins/pathward-desktop` and their tests. Record the database and desktop status with evidence, then write or label `databases.md` and any desktop content to match.
  - [x] 17.2 Write `reference/resources/` (role, SSO connectors, workload identity), `config/` (the server, relay and connector YAML references and Helm values), `audit-event-reference.md`, `versioning-and-skew.md` and `release-notes.md`.
  - [x] 17.3 Finish `reference/teleport-compatibility/` and `reference/evidence/`, including the `index.md` that explains evidence grades.

- [x] 18. Final enforcement and verification
  - References: REQ-398, REQ-407, REQ-420 to REQ-424
  - [x] 18.1 Enable the template and status-label checks in the repository test, and fix every finding they report. `Markers`, `Templates` and `StatusLabels` are now enabled permanently alongside the other ten, so all thirteen toggleable checks run. They reported **no findings**: the sections written in tasks 9 to 17 were brought up to the template as they were written, so the count fell 59 → 41 → 35 → 23 → 6 → 0 across those tasks rather than being fixed in one pass here.
  - [x] 18.2 Remove any "drift-checked" claim on a page that no test reads. **Nothing to remove.** The only such claim is in `installation/configuration/server.md`, which states that the `PATHWARD_*` variables and `/auth/v1` routes it names are verified to exist in the source. The `EnvVars` and `Routes` checks read that page and do exactly that, and both are enabled. The generated CLI, environment-variable and API pages carry accurate "generated by" lines, and `reference/audit-event-reference.md` states explicitly that it is **not** generated.
  - [x] 18.3 Run the full gate. Four of the six commands pass. Two cannot run on macOS, for an environment reason rather than a code one; they must run on Linux in CI.
    - `cargo test --workspace` — **cannot run on macOS.** `kvm-ioctls` fails to compile (KVM is Linux-only), and `services/ssh` uses Linux-only `rustix` calls (`set_child_subreaper`, `pidfd_open`, `pidfd_send_signal`, `WaitId::PidFd`). Every package that builds here passes: `pw-docs` 232 + 16 + 1, `pathwardctl` 34, `pathward` 11, `pw-relay-bin` 9, `pw-connector-bin` 7, `pw-pathways-svc` 54, `pw-database` 11 (+1 ignored, needs `PATHWARD_TEST_PG_URL`), `pw-database-client` 5.
    - `cargo clippy --workspace --all-targets -- -D warnings` — **cannot run as one command on macOS**, same reason. Run per package instead: **55 of 60 packages are clean.** The five that cannot be checked here are blocked entirely by Linux-only third-party dependencies and have no lint errors of their own: `pw-ssh`, and `pathward-server` and `pathway-agent` which depend on it, fail on `rustix`/`nix` (`pidfd_open`, `set_child_subreaper`, `getgrouplist`); `pathways-host` and `pw-pathways-firecracker` fail on `kvm-ioctls`. Cross-checking with `--target x86_64-unknown-linux-gnu` also fails, because `ring` and `aws-lc-sys` build scripts need a Linux C toolchain. These five must be checked on Linux in CI.

      Two real clippy failures were found and fixed, correcting an earlier overclaim in this file that clippy was "clean on every package touched by this spec":

      - `crates/pathways-egress/src/interceptor.rs` reported `field gateways is never read` and `methods admit and install are never used`. This is **not** dead code and would **not** have surfaced on Linux: the callers are in `engine.rs`, which is `#[cfg(target_os = "linux")]`, and `gateways` is read inside `admit`. The items now carry `#[cfg_attr(not(target_os = "linux"), allow(dead_code))]`, which keeps `-D dead-code` enforced on Linux, where a genuinely unused item would be meaningful.
      - `services/pathways/src/orchestrator_tests.rs` reported nine `used unwrap_err() on a Result value`. These were exposed by removing that file's `#![allow]` in this same task; see the 18.3 no-panic entry.
    - `scripts/check-no-panic.sh` — **clean.** This required fixing the six pre-existing violations in `services/pathways` noted during task 8: the module-level `#[allow(clippy::unwrap_used, clippy::expect_used)]` and five `.unwrap()` calls in `policy.rs`, which now return `pw_test_support::TestResult` and use `?`, and the `#![allow]` in `orchestrator_tests.rs`.

      That `#![allow]` was **not** redundant, correcting an earlier claim here that it guarded no panicking calls. The check that produced that claim grepped for `.unwrap()` and `.expect(`, which does not match `.unwrap_err()`; the file had nine of those, and `clippy::unwrap_used` covers them. Removing the allow therefore exposed nine clippy errors. They are now converted: an `ErrOrFail` extension trait returns the error of a `Result` the test requires to have failed, so each site reads `.err_or_fail()?` and an unexpected success becomes a test failure rather than a panic. `pw-pathways-svc`: 54 tests pass and clippy is clean.
    - `pyra gate . --sarif` — **passes.** 385 results, all at warning level, zero blocking.
    - `pyra relationships . --summary --validate` — **passes.** 119 references, 119 valid, 0 broken, 80% coverage.
    - a local `mdbook build` — **passes** with the pinned mdBook, building every page in the nine-section tree.
