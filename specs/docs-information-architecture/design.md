# Documentation information architecture design

## Status

Approved by the project owner on 2026-12-16 for implementation planning. Governing requirements: **OKF-KCVSCV48E47N** ([approved requirements](requirements.md), REQ-343 to REQ-424). That document amends the docs-as-product requirements, OKF-VH63BPJ4MQJ8. The new CI workflow is also governed by the supply-chain requirements, OKF-S6BQCE09D07J and OKF-M0WGN0HK9J43.

## Context

Today `docs/` is 30 flat Markdown files. The only check against the code is `bins/pathwardctl/src/main.rs:1189`, which reads `docs/migrating-from-teleport.md`. The repository has no CI workflow that runs on pull requests: `.github/workflows/` holds only release and publish workflows, and `scripts/ci.sh` runs locally. The repository uses the **SHA-256 object format**, so the existing workflows do not use `actions/checkout` and fetch the exact revision with `git init --object-format`.

The code surfaces the docs need to check have the following shapes:

| Surface | Where it lives | Shape |
|---|---|---|
| `pathwardctl`, `pathward`, `relay` and `connector` flags | `bins/*/src/main.rs` | `#[derive(Parser)] struct Cli`, using clap 4. |
| `pathward-server` flags | `bins/pathward-server/src/main.rs` (lines 129, 168, 169, 287, 969, 1053 and 1054) | Hand-written `std::env::args()` matching. There is no parser. |
| Environment variables, direct reads | Workspace-wide | About 117 distinct `"PATHWARD_…"` string literals. |
| Environment variables, config overrides | `crates/config/src/lib.rs` (`OVERRIDABLE_SECTIONS`, `apply_env_overrides`) | `PATHWARD_<SECTION>_<KEY>` is derived from the serde fields of `Root`. |
| Auth API routes | `services/auth/src/lib.rs` and `services/auth/src/ca_recovery.rs` | About 48 `.route("/auth/v1/…", …)` calls. axum cannot list its routes at runtime. |

## User Need

- **Readers** want a site with a Teleport-style navigation that opens with Pathwarden rather than with Teleport. Each page has the same shape, and each page says how mature the capability it describes is.
- **Maintainers** want to move pages without stranding links. They also want concrete claims checked against the code automatically, without keeping a second hand-written list.

## Constraints

- **Plain Markdown.** Content stays CommonMark with GitHub-style alerts, and must render correctly both on github.com and on the site (REQ-411).
- **No `unwrap` or `expect` anywhere.** `AGENTS.md` forbids `.unwrap()` and `.expect()` under any circumstances, which is stricter than REQ-424. New code returns `Result` everywhere, tests included, and `scripts/check-no-panic.sh` must stay clean.
- **No new third-party Rust dependencies unless needed.** `deny.toml` and the supply-chain Canon govern the dependency set. The design uses crates already in the workspace: `clap`, `serde` and `serde_json`, plus `regex`, which is already in `Cargo.lock` as a transitive dependency and becomes a direct dependency of `pw-docs` only. Markdown is parsed with a small purpose-built scanner (fences, headings, links), not a new Markdown crate.
- **CI checks out by exact SHA.** It reuses the existing exact-SHA, SHA-256-aware fetch pattern instead of `actions/checkout`. Every `uses:` is pinned by commit SHA (REQ-414), and mdBook is pinned with a SHA-256 checksum (REQ-415).
- **No network in tests.** Link checks apply to relative links only. Absolute URLs are not fetched.

## Design

### Architecture overview

```mermaid
flowchart LR
  subgraph repo[Repository]
    md[docs/**/*.md<br/>README.md]
    summary[docs/SUMMARY.md]
    code[bins/*, crates/config,<br/>services/auth]
    gen[docs/reference/**<br/>generated pages]
  end
  subgraph pwdocs[crates/docs · pw-docs]
    lib[checks library]
    cli[pw-docs binary:<br/>generate · preprocess]
  end
  md --> lib
  summary --> lib
  code -- source scan --> lib
  code -- source scan --> cli
  cli -- writes --> gen
  bins[bin test modules<br/>clap CommandFactory] -- render + compare --> gen
  bins -- parse docs command lines --> md
  md --> mdbook[mdBook build]
  cli -- preprocessor --> mdbook
  mdbook --> pages[GitHub Pages]
```

The design has three parts:

1. **`pw-docs`.** A new workspace crate at `crates/docs`, with a library and a binary.
   - The library holds every documentation check and runs under `cargo test --workspace`.
   - The binary has two jobs. It regenerates the reference pages that are derived from source scans, and it acts as the mdBook preprocessor.
2. **Per-binary test modules.** These sit in `bins/{pathwardctl,pathward,relay,connector,pathward-server}`. They render each binary's CLI reference and check documented command lines against the real parser. Those types are private to each binary, so these checks can only run inside the binary.
3. **`.github/workflows/docs.yml`.** It runs the checks and builds the site on every pull request, and deploys to GitHub Pages on every push to `main`.

### Site layout: REQ-343 to REQ-349 and REQ-355 to REQ-394

`book.toml` sits at the **repository root**:
- `src = "docs"` points mdBook at the docs.
- `build-dir = "target/book"` keeps the output under the existing gitignored `target/` (REQ-416).
- `git-repository-url` and `edit-url-template = "https://github.com/path-warden/pathwarden/edit/main/docs/{path}"` give each page its source link (REQ-410).
- Search is enabled (REQ-409).
- `site-url = "/pathwarden/"` is set.
- `additional-css = ["docs/theme/pathwarden.css"]` adds the alert styles.

The page tree is the site map in `docs-restructure-plan.md` §3, with these corrections:
- `book.toml` moves to the repository root.
- `docs/theme/pathwarden.css` is added.
- `teleport-configuration-comparison.md` was already deleted.

At the top level, `docs/` holds `index.md`, `SUMMARY.md`, `assets/` and `theme/`. It has nine section directories, in the order `introduction`, `get-started`, `core-concepts`, `installation` (with `operations/` nested under it in `SUMMARY.md`), `user-guides`, `zero-trust-access`, `workload-identity`, `identity-governance-and-security` and `reference`. Each section directory has an `index.md` landing page (REQ-344). `docs/README.md` is deleted (REQ-353), and `docs/index.md` is the mdBook introduction page.

**Existing content mapping.** Every existing file is accounted for. Splits are listed by source section, so that no content or claim is lost.

| Source | Destination |
|---|---|
| `quickstart.md` §1–4 | `get-started/1-deploy-a-cluster.md` |
| `quickstart.md` §5 | `get-started/2-connect-a-resource.md` and `zero-trust-access/enroll-resources/applications.md` |
| `migrating-from-teleport.md` | `get-started/migrate-from-teleport.md`. The `include_str!` path is updated (REQ-354). |
| `admin-guide.md` §1 Configuration model and Core server variables | `installation/configuration/index.md` and `installation/configuration/server.md` |
| `admin-guide.md` Native workload identity definitions; §3 Workload credentials; Managed signer rotation; Workload issuer restart and offline restore; Native workload issuer migration | `workload-identity/` (`x509-and-jwt-credentials.md`, `signer-rotation-and-restore.md`, `native-workload-issuer.md`, `workload-api-sidecar.md`) |
| `admin-guide.md` Okta operations; Browser administration | `zero-trust-access/sso/okta.md` and `user-guides/admin-console.md` |
| `admin-guide.md` §2 Roles | `zero-trust-access/access-controls/rbac.md` and `reference/resources/role.md` |
| `admin-guide.md` §3 Token join and Kubernetes ServiceAccount join; Kubernetes workload projection profile | `core-concepts/joining.md` and `workload-identity/kubernetes-serviceaccount-join.md` |
| `admin-guide.md` §4 SSO | `zero-trust-access/sso/index.md` |
| `admin-guide.md` §5 Session controls | `zero-trust-access/access-controls/session-ttl.md` and `mfa-and-webauthn.md` |
| `admin-guide.md` §6 Revocation | `zero-trust-access/access-controls/locks.md` |
| `admin-guide.md` §7 Backend and HA | `installation/storage-backends.md` and `installation/operations/availability.md` |
| `admin-guide.md` Pathway admission and recovery | `zero-trust-access/enroll-resources/pathways.md` |
| `saml.md` | `zero-trust-access/sso/{index,oidc,okta,github,saml,logout-and-recovery}.md`; its Troubleshooting section goes to `user-guides/troubleshooting.md` |
| `okta-saml-worksheet.md` | `zero-trust-access/sso/okta-saml.md` |
| `okta-operations.md` | Login lanes go to `zero-trust-access/sso/okta.md`. Workforce and SCIM, apps and groups, and write-back go to `identity-governance-and-security/governance/`. P22 goes to `security/identity-security-telemetry.md`. Key and pin rotation goes to `zero-trust-access/sso/okta.md`. |
| `wp6-clients.md` | Browser login goes to `user-guides/log-in.md`, SSH to `user-guides/access-ssh.md`, Kubernetes to `user-guides/access-kubernetes.md`, Machines to `workload-identity/bot-identities.md`, and Revocation to `access-controls/locks.md`. The Teleport mapping table goes to `reference/teleport-compatibility/client-mapping.md`. |
| `wp6-roles.md` | `zero-trust-access/access-controls/rbac.md` (examples) |
| `wp7-availability.md`, `wp7-restore.md` | `installation/operations/availability.md` and `backup-and-restore.md` |
| `wp7-enrollment.md` | `workload-identity/kubernetes-serviceaccount-join.md`; its qualification half goes to `reference/evidence/kubernetes-enrollment.md` |
| `wp8-federation.md` | `zero-trust-access/federation.md` |
| `wp8-platform.md` | Machines goes to `workload-identity/bot-identities.md`, the AWS workflow to `governance/aws-assignment-workflow.md`, and the rejection tables to `reference/teleport-compatibility/platform-boundaries.md` |
| `wp8-protocols.md` | `reference/teleport-compatibility/configuration-mapping.md` |
| `wp8-history.md` | `reference/teleport-compatibility/recording-history.md` |
| `wp9-release.md` | `reference/teleport-compatibility/migration-release-boundaries.md` |
| `wp9-fresh-install.md` | `reference/evidence/fresh-install-saml.md` |
| `pathwarden-vs-teleport.md` | `reference/teleport-compatibility/index.md`; its status rows feed `introduction/capability-status.md` |
| `teleport-sso-provider-parity.md` | `reference/teleport-compatibility/sso-provider-parity.md` |
| `okta-offline-acceptance.md`, `okta-saml-qualification.md`, `provider-qualification.md` and `provider-qualification-sources.md` (merged) | `reference/evidence/` |
| `threat-model.md` | `identity-governance-and-security/security/threat-model.md` |
| `versioning.md` | Procedure goes to `installation/operations/upgrades.md`; policy goes to `reference/versioning-and-skew.md`. The code comments in `crates/upgrade` and `pathwardctl` are updated. |
| `load-soak.md` | `installation/operations/load-testing.md`. The `scripts/soak.sh` comment is updated. |
| `README.md` (root) sections | See `docs-restructure-plan.md` §4 |

On 2026-12-16 the owner recorded these as supported operator install paths. On inspection during task 12 they are not, and on 2026-12-16 the owner decided to **omit** all three from the documentation under the second branch of REQ-375. The evidence for the reversal:

- `deploy/systemd/` contains one file, `pathways-host.service`. Its `ExecStart` runs `/usr/local/bin/pathways-host` and no other binary, and it requires an already-running control plane through `${PATHWARD_PROXY_ADDR}`. No unit exists for `pathward-server`, `relay` or `connector`.
- `deploy/docker/` contains two Dockerfiles and a dockerignore, with no `EXPOSE`, `CMD` or `HEALTHCHECK` in any final stage and no compose file anywhere under `deploy/`. It builds the images the Helm charts install, and `deploy/README.md:11` scopes the directory to local integration testing rather than production.
- `deploy/terraform/` is a Terraform provider registering one resource, `pathwarden_sso_connector`, which shells out to `pathwardctl`. It provisions no infrastructure and requires a reachable, credentialed control plane to exist first. Its README states there is no published registry binary.

No `installation/systemd.md`, `installation/docker.md` or `installation/terraform.md` page is written. Kubernetes with the three operator Helm charts is the only documented deployment path, alongside the binary and source installs REQ-371 requires. Should any of these three become a real install path later, it gets a page then.

### Page metadata: REQ-395 to REQ-401

Every page under `docs/` except `SUMMARY.md` starts with one HTML comment, which neither GitHub nor mdBook displays:

```
<!-- doc: <kind>[ capability] -->
```

The kinds and what each requires:

| Kind | Used for | Required H2 sections, in order |
|---|---|---|
| `landing` | `index.md` files | None. Must link to every sibling page (REQ-344). |
| `guide` | Get Started, User Guides, product how-tos | How it works · Prerequisites · `Step 1/N…` (at least one) · *(Roll back, if present, comes before Troubleshooting)* · Verify · Troubleshooting · Next steps |
| `concept` | Core Concepts, Introduction | None; must contain no `Step` headings (REQ-369) |
| `reference` | Reference | None; generated pages carry a "Generated by …" line |
| `evidence` | `reference/evidence/` | None |
| `status` | Pages for capabilities that are not available, such as access requests | Status line only |

The `capability` flag marks a page that describes a product capability. Such a page must contain exactly one status line (REQ-399):

```
> **Status:** Available · [Evidence](<relative link>)
```

The label is one of `Available`, `Qualified offline`, `Preview` or `Not available`. Every label except `Not available` requires an evidence link (REQ-400). For `Available`, the link must resolve to a test, source file or `reference/evidence/` page in the repository (REQ-401). The checker confirms that the link exists and is of that kind. Whether the claim is semantically true stays a review responsibility, so the checker never upgrades a label. REQ-402 is handled as a gating task: the databases and desktop pages ship as `Not available` until that task records what the code actually does.

The **Verify** section of a guide that grants access must contain the literal subheadings `### Allowed` and `### Denied` (REQ-397). This is what makes the allowed-and-denied rule machine-checkable.

### `pw-docs` library: the checks

`crates/docs/src/lib.rs` exposes one entry point, `pub fn check_repository(root: &Path) -> Result<Report, Error>`, which runs every check below. A `#[test]` in the crate calls it and fails, listing every finding, when the report is not empty.

| Check | Requirement | Behavior |
|---|---|---|
| Navigation | REQ-345 to REQ-347 | Parses the `SUMMARY.md` link list. Reports pages missing from it, listed paths that do not exist, and duplicate entries. |
| Sections | REQ-343 | Checks that the top-level `SUMMARY.md` parts match the nine titles in order. |
| Links | REQ-350, REQ-351 | Covers every tracked `*.md` file, as listed by `git ls-files` (with a file-walk fallback that honors `.gitignore`). For each relative link it resolves the target path, and for each `#fragment` it checks for a matching heading slug in the target. Absolute URLs and `mailto:` links are skipped. |
| Slug agreement | Risk mitigation for REQ-351 | For every heading that some link targets, computes both the GitHub slug and the mdBook slug. Any disagreement is reported, so an anchor that works on GitHub cannot break on the site. |
| Names | REQ-349 | Fails if any path under `docs/` matches `(?i)\bwp[0-9]+\b` or `\bP[0-9]{2}\b`. |
| Templates | REQ-395 to REQ-398 and REQ-369 | Enforces the rules in the page metadata table above. |
| Status labels | REQ-399 to REQ-401 | Applies the grammar and evidence rules above. |
| Purged paths | REQ-419 | Fails if any of the nine paths purged on 2026-12-16 is tracked again. This list is policy, so it is hand-maintained on purpose. |
| Accessibility | See Accessibility | Every image needs non-empty alt text, heading levels must not skip, and link text may not be "here" or "this". |
| Drift: environment variables | REQ-403, REQ-406 | See below. |
| Drift: routes | REQ-404, REQ-406 | See below. |
| Generated pages | REQ-390 | Regenerates the environment-variable and route pages in memory and compares them byte-for-byte with the committed files. |
| README | REQ-358 to REQ-360 | Checks that the required sections are present. Every docs link must use the site URL, with a repository path in the same table row or sentence. No heading may be `Step …`, and no fenced block may have more than 3 commands. |

**Source scanning for drift (REQ-406).** `scan_env_vars(root)` collects the `"PATHWARD_[A-Z0-9_]+"` string literals from non-test Rust sources under `crates/`, `services/` and `bins/`. Files under `tests/` and code after `#[cfg(test)]` are excluded, by stopping the scan of a file at its first `#[cfg(test)]` line.

The config overrides come from a new function, `pw_config::override_variables() -> Vec<String>`. It serializes a fully populated `Root` and walks its scalar keys for each `OVERRIDABLE_SECTIONS` entry. That is the same set `apply_env_overrides` accepts, so the code stays the single source of truth.

A documented variable passes if it is in either set. The documentation-only placeholder `PATHWARD_<SECTION>_<KEY>` is allowed by name.

`scan_routes(root)` matches `.route("…"` in `services/auth/src/lib.rs` and `ca_recovery.rs`. It records each path and its method wrapper (`get`, `post`, `put`, `delete`) for the route page. Documented routes are matched with `{param}` and `:param` segments treated as equivalent.

### `pw-docs` binary

The binary has two subcommands:

- **`pw-docs generate`** rewrites `docs/reference/config/environment-variables.md` and `docs/reference/api/auth-routes.md` from the scans. It writes to a temporary file in the same directory and then renames it over the target.
- **`pw-docs preprocess`** implements the mdBook preprocessor protocol: it answers `supports <renderer>`, and otherwise reads `[context, book]` JSON on stdin and writes the book to stdout. It makes three changes to every chapter:
  1. It rewrites relative links that leave `docs/` (such as `../ARCHITECTURE.md` or `../deploy/helm/…/README.md`) to `https://github.com/path-warden/pathwarden/blob/main/<path>`. Without this, they would 404 on the site, because mdBook only publishes `src`.
  2. It converts GitHub alerts (`> [!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) into `<div class="pw-alert pw-alert-note">…</div>` blocks, styled by `docs/theme/pathwarden.css`.
  3. It strips the `<!-- doc: … -->` marker.

  This keeps the Markdown sources portable (REQ-411) and makes the site's output independent of whether a given mdBook version renders alerts. `book.toml` invokes it as `command = "cargo run --quiet --locked -p pw-docs -- preprocess"`. CI calls the prebuilt binary through the `PW_DOCS_BIN` path.

### Per-binary CLI reference and command checks: REQ-386, REQ-387 and REQ-405

`pw-docs` exposes these helpers:
- `render_cli(cmd: &clap::Command) -> String` walks the subcommands and arguments, with their help text, defaults and environment bindings, and renders deterministic Markdown. This means no new `clap_markdown` dependency.
- `documented_command_lines(root, program) -> Vec<DocCommand>` extracts command lines that start with `program` from fenced `sh`, `bash` or `console` blocks across `docs/` and `README.md`. It strips a `$ ` prompt, joins `\` continuations, and cuts at `|`, `&&`, `;` and `>`. It replaces `<placeholder>` with `x`, and replaces `$VAR` and `"$var"` with `x`. Each result keeps its file and line.

Each of `pathwardctl`, `pathward`, `relay` (package `pw-relay-bin`) and `connector` (package `pw-connector-bin`) gets a `#[cfg(test)] mod docs` with two tests. `pw-docs` is added as a dev-dependency.
- `cli_reference_is_current` renders `Cli::command()` and compares the result with `docs/reference/cli/<bin>.md`. When `DOCS_BLESS=1` is set, it writes the file instead. The name deliberately has no `PATHWARD_` prefix, so it cannot leak into the environment-variable reference.
- `documented_commands_parse` calls `Cli::try_parse_from` on every extracted line and reports each failure with its file and line.

**`pathward-server` (Open Question 2).** It has no parser. This design introduces `const SERVER_FLAGS: &[ServerFlag]` (name, takes-value and help) in `bins/pathward-server/src/flags.rs`. Every existing `arg == "--…"` comparison is replaced by a lookup into that table. An unknown flag stays ignored, which matches today's behavior, so nothing changes at runtime. `render_server_flags` generates `reference/cli/pathward-server.md` from the table. The documented-commands test rejects any `--flag` that is not in it.

The existing `migration_guide_references_only_real_cli_flags` test keeps its assertions, and only its `include_str!` path changes.

### CI and publishing: REQ-412 to REQ-416

`.github/workflows/docs.yml`:

```
on:  pull_request (all paths) · push to main · workflow_dispatch
permissions: contents: read            (workflow default)
concurrency: docs-${{ github.ref }}, cancel-in-progress for PRs
jobs:
  check:   exact-SHA fetch (existing SHA-256-aware pattern)
           → rustup toolchain from rust-toolchain.toml → apt protobuf-compiler
           → cargo test --locked -p pw-docs -p pathwardctl -p pathward -p pw-relay-bin -p pw-connector-bin -p pathward-server
           → cargo build --locked --release -p pw-docs
           → install pinned mdBook (curl + sha256sum --check, Helm-install pattern)
           → PW_DOCS_BIN=target/release/pw-docs mdbook build   (output: target/book)
           → push to main only: actions/upload-pages-artifact@<sha> (path target/book)
  deploy:  needs check · if push to main · environment github-pages
           permissions: pages: write, id-token: write
           actions/deploy-pages@<sha>
```

PRs run on all paths, not only `docs/**`. Drift checks fail when *code* changes too, such as a renamed flag. This is a superset of REQ-412. Fork PRs get `contents: read` and never reach `deploy`.

The action SHAs and the mdBook version and checksum are resolved when the workflow is written, and recorded with `# vX.Y.Z` comments, matching `release.yml`.

GitHub Pages must be enabled once by the owner, with "GitHub Actions" as the source. That is a repository setting, not code.

### Error handling

- **Every check collects all its findings before failing.** A finding has the form `{check, file, line, message}`. The test prints every finding, so one run shows all breakage. I/O and parse errors become findings (`could not read …`) instead of aborting the run, except when the repository root itself cannot be read.
- **The preprocessor fails closed.** Malformed JSON, an unknown alert type or an unterminated alert block makes it exit non-zero with the chapter path. mdBook then fails the build, so there is no silent partial output.
- **Generation never runs implicitly.** `generate` and bless mode run only when asked, so CI can only *detect* stale pages and never rewrites them. Writes go through a temporary file and a rename.
- **Ambiguous extraction is refused.** A command line that cannot be reduced to one invocation, such as one using `$(…)` substitution, is reported as `unparseable documented command`. It is never silently skipped. Authors either rewrite the example or mark the block's info string `sh,no-check` for illustrative pseudo-commands, and the checker counts and lists these exemptions in its output.

### Testing strategy

- **Unit tests in `pw-docs`** cover:
  - slug generation, for both algorithms
  - link parsing (inline, reference-style, angle-bracket, and with titles)
  - SUMMARY parsing
  - marker and template parsing
  - status-line grammar
  - the command-line extraction cases (continuations, prompts, pipes, placeholders)
  - alert conversion and outside-link rewriting in the preprocessor

  Each case has a passing and a failing fixture under `crates/docs/tests/fixtures/`.
- **A repository test**, `check_repository`, runs against the real tree.
- **Per-binary tests**, `cli_reference_is_current` and `documented_commands_parse`, run in each binary.
- **A behavior-preservation test for `pathward-server`.** Every flag that existed before the `SERVER_FLAGS` refactor is still accepted, and the unchanged startup paths still behave as before. The existing tests of the server binary are run as well.
- **Phase gates (REQ-420 to REQ-423):**
  - `cargo test --workspace` passes.
  - `cargo clippy --workspace --all-targets -- -D warnings` passes.
  - `scripts/check-no-panic.sh` passes.
  - `pyra gate .` reports no blocking findings.
  - `pyra relationships . --summary --validate` reports no blocking failures.
  - A local `mdbook build` succeeds, and at least one alert, one outside link and one cross-page anchor are spot-checked in `target/book`.
- **Ordering.** The link, navigation and purged-path checks land in the *same change* as the first file move, so no commit can leave the tree with broken links.

## Rationale

- **One in-repo crate for checks, generation and the preprocessor.** It keeps the logic in Rust under the existing quality gates, needs no network, and adds no new external tools beyond the mdBook binary itself.
- **Source scanning for environment variables and routes.** axum cannot list its routes, and the environment reads are spread across the workspace. A scan of the real source meets REQ-406 without the large refactor that a central registry would need. Config overrides come from `pw_config` itself, because those keys are computed, not literal.
- **CLI checks inside each binary.** The `Cli` types are private to each binary. Testing in place avoids turning binaries into libraries.
- **A table for `pathward-server` flags.** This is the smallest change that gives that binary a single source of truth for its flags. The alternative, scanning `arg == "--x"` literals, would document only flag names and could not stop new ad hoc flags from appearing.
- **HTML-comment page markers.** They are explicit, invisible in both renderers and cheap to parse. YAML front matter is visible on both GitHub and mdBook.
- **`book.toml` at the repository root.** That lets the build directory sit under the already-ignored `target/` and keeps `docs/` content-only.

## Alternatives

- **Docusaurus or MkDocs Material.** Both have richer UX, such as tabs, card grids and versioning. Both were rejected by owner decision D3 (mdBook), because they need a Node or Python toolchain and push content toward generator-only syntax.
- **`mdbook-linkcheck` or `lychee`.** Rejected. They check only the rendered book or need network access, and they cannot check links in files outside `docs/` (REQ-350).
- **`mdbook-alerts` or relying on native mdBook alerts.** Rejected in favor of the in-repo preprocessor, which also has to rewrite outside links. One preprocessor handles both without a second third-party binary.
- **The `clap_markdown` crate.** Rejected, because it is a new dependency and its output format is not under our control. The renderer needed is about 150 lines.
- **Running built binaries with `--help`.** Rejected. It depends on help formatting and terminal width, and needs every binary built before the docs tests run.
- **A central route and environment-variable registry in the code.** This is the more rigorous option but needs a large cross-crate refactor. It is deferred, because the scan can be replaced later without changing the check interface.

## Accessibility

- Every image has descriptive alt text, and the checker enforces that it is not empty.
- Every Mermaid diagram is followed by a one-paragraph text description.
- Heading levels never skip, which the checker enforces, so the site's table of contents and screen readers get a valid outline.
- Link text describes its target, and "here" or "this" alone is rejected.
- Alert styles in `pathwarden.css` use text labels (Note, Warning) as well as color, and meet WCAG AA contrast in both the light and dark mdBook themes.
- Status labels are text, not icons alone.

## Style Guidance

- Headings use sentence case and avoid punctuation that slugs differently on GitHub and mdBook. The slug-agreement check catches cases that slip through.
- Write in second person and present tense. Name the actor in every step ("On the operator workstation, run…").
- Use Pathwarden terms throughout. Teleport names appear only in `get-started/migrate-from-teleport.md` and `reference/teleport-compatibility/`.
- Roadmap language is never written as present fact. Volatile facts (evidence runs, version support) carry a UTC date.
- Each page has one purpose. When a page needs another page's concept, it links to that page instead of restating it.
- Command examples are copy-pasteable. Placeholders use `<angle-brackets>`, and secrets are never inline.

## Open Questions

1. **mdBook version and checksum.** These are chosen when the workflow is written: the latest stable release at that time, recorded with its SHA-256.
2. **Resolved 2026-12-16:** the owner accepted the `SERVER_FLAGS` table refactor, which changes no behavior.
3. **Coverage of `override_variables()`.** If some `Root` section cannot be fully populated generically (for example, enum-typed sections), the function lists those sections as `PATHWARD_<SECTION>_*`, and the reference links to the YAML reference for their keys. This needs confirming during implementation.
4. **Resolved 2026-12-16, revised 2026-12-16 after inspection:** `deploy/systemd`, `deploy/docker` and `deploy/terraform` are **not** supported operator install paths and are omitted from the documentation under REQ-375's second branch. Kubernetes with the operator Helm charts is the only documented deployment path. See the content-mapping section for the evidence.
5. **Database and desktop status** (REQ-402). This is resolved by a task that inspects `crates/database`, `crates/database-client` and `bins/pathward-desktop` and their tests before those pages are written.
