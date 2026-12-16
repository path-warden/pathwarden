---
schema_version: 1
id: OKF-KCVSCV48E47N
type: requirement
---

# Documentation information architecture requirements

## Problem

Pathwarden's documentation is a flat set of 30 Markdown files under `docs/`, plus a README that does the job of an installation guide. An operator who has never used Teleport has no path in. There is no introduction, no ordered getting-started sequence, no concept pages and no glossary. Many files are named after internal work packages (`wp6-clients.md`, `wp8-platform.md`). How-to guides sit next to qualification records and parity research. Several guides explain Pathwarden only by mapping it from Teleport. One 458-line admin guide covers five different subjects. `docs/README.md` lists only about half of the files.

This specification amends the docs-as-product requirements (`OKF-VH63BPJ4MQJ8`). It keeps that document's organizing discipline: **documentation claims about the software are true and checked against the code**. On top of that discipline, it adds a navigable information architecture modeled on the Teleport documentation (reviewed 2026-12-16). There are nine top-level sections: Introduction; Get Started; Core Concepts; Installation and Configuration; User Guides; Zero Trust Access; Workload Identity; Identity Governance and Security; and Reference. The docs are published as a GitHub Pages site built from the repository, and every page stays plain Markdown that also renders on github.com.

Owner decisions of 2026-12-16 that this specification records:

- **D1, clean break.** Moved pages get no redirect or "moved" stubs. Every inbound link is rewritten.
- **D2, internal material stays private.** Business, pricing, launch, gameplan, competitive-evaluation and migration-assessment documents have been purged from the public repository. They are cited only as private sources.
- **D3, a Pages site with Markdown sources, built with mdBook.**

**Supersession.** This specification supersedes the following parts of `OKF-VH63BPJ4MQJ8`, and leaves the rest of that document in force:

- REQ-189: a fixed list of present and absent capabilities. It is replaced by evidence-backed status labels; SAML, for example, now ships.
- REQ-193: a quickstart Helm path on `deploy/helm/pathwarden`, which is now an integration fixture. It is replaced by `deploy/helm/pathwarden-cluster`.
- REQ-208: `docs/README.md` as the index. It is replaced by `docs/index.md` and `docs/SUMMARY.md`.
- That document's non-goal excluding a documentation site or static-site generator.

It also supersedes REQ-256 of the semver upgrade-policy requirements (`OKF-N28S78XR39KB`), which required `docs/README.md` to link to the versioning document. That file no longer exists. Its replacement is: `docs/index.md` and the Reference landing page `docs/reference/index.md` link to `docs/reference/versioning-and-skew.md`, and the documentation link-integrity test covers those links (REQ-350). This change was approved by the project owner on 2026-12-16.
**Out of scope:**
- Rewriting `ARCHITECTURE.md`, `CONTRIBUTING.md`, `SECURITY.md` or `RELEASING.md`. They stay at the repository root and are linked from the docs.
- Versioned (per-release) documentation.
- A custom domain.
- Documentation for capabilities that do not ship. Such a capability gets a status page only.

## Requirements

### Site structure and navigation

#### User Story: As an operator new to Pathwarden, I want documentation grouped into a small number of predictable sections, so that I can find what I need without knowing Pathwarden's internal history.

[REQ-343] The documentation SHALL be organized under `docs/` into exactly nine top-level sections, in this order: Introduction, Get Started, Core Concepts, Installation and Configuration, User Guides, Zero Trust Access, Workload Identity, Identity Governance and Security, Reference.
[REQ-344] Each top-level section SHALL have a landing page that links to every page in that section with a one-line description.
[REQ-345] The file `docs/SUMMARY.md` SHALL list every published documentation page exactly once, nested under its top-level section.
[REQ-346] IF a Markdown page exists under `docs/` and is not listed in `docs/SUMMARY.md`, THEN the documentation test suite SHALL fail and name the page.
[REQ-347] IF `docs/SUMMARY.md` lists a path that does not exist, THEN the documentation test suite SHALL fail and name the path.
[REQ-348] The documentation home page `docs/index.md` SHALL route a reader to one of three starting paths: local evaluation, a Kubernetes deployment, and migration from Teleport.
[REQ-349] Documentation file and directory names SHALL NOT contain internal work-package identifiers such as `wp6`, `WP8` or `P22`.

### Link integrity and the clean break

#### User Story: As a maintainer, I want every documentation link to resolve and no legacy stubs to maintain, so that moving a page cannot silently strand a reader.

[REQ-350] WHEN the documentation test suite runs, THEN it SHALL fail on any relative Markdown link, in any tracked Markdown file in the repository, whose target file does not exist.
[REQ-351] WHEN the documentation test suite runs, THEN it SHALL fail on any relative Markdown link whose `#fragment` does not match a heading anchor in the target file.
[REQ-352] WHEN a documentation page moves, THEN the change SHALL rewrite every inbound reference to the page's new path, including references in code, Canon, specs, chart READMEs and examples.
[REQ-353] The restructure SHALL NOT leave redirect, placeholder or "moved to" stub pages at former paths.
[REQ-354] WHEN a page that code embeds at compile time is moved, THEN the embedding path SHALL be updated so that the existing drift-check test continues to compile and pass.

### Introduction and README

#### User Story: As an evaluator arriving at the repository, I want a short landing page that tells me what Pathwarden is and where to go next, so that I can decide quickly whether it fits my problem.

[REQ-355] The Introduction section SHALL explain the problem Pathwarden solves, its component model and its use cases without requiring knowledge of Teleport.
[REQ-356] The Introduction section SHALL contain a single capability-status page listing each product capability with its status label and a link to its documentation page.
[REQ-357] The Introduction section SHALL contain a licensing page that explains the FSL-1.1 terms, the Competing Use restriction and the two-year conversion to Apache 2.0.
[REQ-358] `README.md` SHALL contain a product summary, a one-row-per-product-area table linking to each product section's landing page, the five Get Started steps, minimal install commands, a documentation map, and the development, security and license sections.
[REQ-359] Each documentation link in `README.md` SHALL point to the published site page, with the equivalent repository path given alongside it.
[REQ-360] `README.md` SHALL NOT contain multi-step procedures, configuration tables or command references that belong in the documentation sections.

### Get Started

#### User Story: As a first-time operator, I want an ordered sequence that takes me from nothing to a working, access-controlled resource, so that I learn the product by using it.

[REQ-361] The Get Started section SHALL present five numbered steps, in this order: deploy a cluster, connect a resource, manage access, set up single sign-on, review audit.
[REQ-362] The Get Started section SHALL include a local evaluation page that launches `pathward-server` as a single binary, bootstraps the first administrator and issues a credential with `pathwardctl`.
[REQ-363] The deploy-a-cluster step SHALL use the `deploy/helm/pathwarden-cluster` chart and its minimum required values.
[REQ-364] WHEN a reader completes the manage-access step, THEN the page SHALL have directed them to verify one allowed request and one denied request.
[REQ-365] The set-up-SSO step SHALL instruct the reader to keep and test an independent local recovery login before making an SSO connector the default.
[REQ-366] The Get Started section SHALL include the Teleport migration guide as a separate entry that is not one of the five numbered steps.

### Core Concepts

#### User Story: As an operator, I want each Pathwarden concept explained once in one place, so that guides can link to it instead of re-explaining it.

[REQ-367] The Core Concepts section SHALL contain one page for each of these concepts: architecture, identities, certificates and trust, roles and labels, joining, sessions and revocation, Pathways, and federation.
[REQ-368] The Core Concepts section SHALL contain a glossary that defines every term used as a section or page title elsewhere in the documentation.
[REQ-369] A Core Concepts page SHALL NOT contain step-by-step procedures.
[REQ-370] The Core Concepts pages SHALL NOT contradict the trust-boundary and component descriptions in `ARCHITECTURE.md`.

### Installation, configuration and operations

#### User Story: As a platform engineer, I want installation, configuration and day-two operations documented separately from feature guides, so that I can plan and run a deployment.

[REQ-371] The Installation and Configuration section SHALL document each supported install method: published release binaries, build from source, and each operator Helm chart (`pathwarden-cluster`, `pathwarden-kube-agent`, `pathwarden-connector`).
[REQ-372] The Installation and Configuration section SHALL document the configuration model and the server, relay and connector configuration surfaces.
[REQ-373] The Installation and Configuration section SHALL document upgrades, backup and restore, availability limits, CA rotation, monitoring and load testing as distinct pages.
[REQ-374] The Installation and Configuration section SHALL include a production checklist covering sealing-key escrow, local recovery login, backups and the supported single-writer topology.
[REQ-375] IF an install target under `deploy/` (systemd, Docker, Terraform) is not a supported operator path, THEN the documentation SHALL either label it unsupported or omit it.

### User Guides

#### User Story: As an end user or operator, I want task-focused guides for the clients I use every day, so that I can log in and reach resources without reading the administrator material.

[REQ-376] The User Guides section SHALL contain guides for installing clients, logging in, accessing applications, accessing SSH hosts, accessing Kubernetes, using the admin console, common `pathwardctl` operator tasks, and troubleshooting.
[REQ-377] A User Guides page SHALL describe Pathwarden behavior without requiring the reader to know the equivalent Teleport command.

### Product sections

#### User Story: As an evaluator or operator, I want each product area documented with its own landing page, enrollment guides and access controls, so that I can adopt one area without reading the others.

[REQ-378] The Zero Trust Access section SHALL contain resource-enrollment pages for applications, TCP services, SSH servers, Kubernetes clusters, databases and Pathways.
[REQ-379] The Zero Trust Access section SHALL contain access-control pages for RBAC, MFA and WebAuthn, session TTL, and locks.
[REQ-380] The Zero Trust Access section SHALL contain one SSO page for each supported connector type: generic OIDC, Okta OIDC, Okta SAML, GitHub OAuth, and SAML 2.0.
[REQ-381] The Zero Trust Access section SHALL contain pages for audit events, session recording and federation.
[REQ-382] The Workload Identity section SHALL contain pages for bot identities, Kubernetes ServiceAccount join, the native workload issuer, the Workload API sidecar, X.509 and JWT credentials, CI/CD use, and signer rotation and restore.
[REQ-383] The Workload Identity section SHALL contain a getting-started guide that enrolls one Kubernetes workload and verifies one allowed and one denied mTLS request.
[REQ-384] The Identity Governance and Security section SHALL contain pages for workforce sync and SCIM, apps and group assignments, the typed AWS assignment workflow, SAML issuance, identity security telemetry, the threat model, security practices, supply-chain verification, and vulnerability reporting.
[REQ-385] The Identity Governance and Security section SHALL contain an access-requests page that states the capability is not available and describes the supported alternative.

### Reference

#### User Story: As an operator writing automation, I want exact lookup pages for commands, configuration and resources, so that I do not have to infer them from guides.

[REQ-386] The Reference section SHALL contain a CLI reference page for each of `pathward`, `pathwardctl`, `pathward-server`, `relay` and `connector`.
[REQ-387] The CLI reference pages SHALL be generated from the binaries' command-line parsers.
[REQ-388] The Reference section SHALL contain an environment-variable reference generated from the `PATHWARD_*` variables that the code reads.
[REQ-389] The Reference section SHALL contain an auth API route reference generated from the server's route table.
[REQ-390] IF a committed generated reference page differs from the output of its generator, THEN the documentation test suite SHALL fail and name the stale page.
[REQ-391] The Reference section SHALL contain reference pages for the role resource, SSO connector resources, workload identity resources, Helm values and audit events.
[REQ-392] The Reference section SHALL contain a Teleport compatibility subsection that holds the capability comparison and the configuration, client, SSO, platform, recording-history and migration-boundary mappings.
[REQ-393] The Reference section SHALL contain an evidence subsection that holds qualification records and explains how to read their evidence grades.
[REQ-394] Generated reference pages SHALL be committed as plain Markdown.

### Page templates and capability status

#### User Story: As a reader, I want every guide to follow the same shape and to say plainly how mature the capability is, so that I can trust what I am about to deploy.

[REQ-395] Each guide page in Get Started, User Guides and the three product sections SHALL contain, in order, the sections How it works, Prerequisites, the numbered steps, Verify, Troubleshooting and Next steps.
[REQ-396] WHERE a guide's steps are reversible, the guide SHALL include a Roll back section before Troubleshooting.
[REQ-397] The Verify section of a guide that grants access SHALL show one allowed request and one denied request.
[REQ-398] IF a guide page is missing a required template section, THEN the documentation test suite SHALL fail and name the page and the missing section.
[REQ-399] Each capability page SHALL display exactly one status label from the set Available, Qualified offline, Preview, Not available.
[REQ-400] Each status label other than Not available SHALL link to the evidence that supports it.
[REQ-401] WHEN a page labels a capability Available, THEN that claim SHALL correspond to a shipped symbol, endpoint, CLI flag or test in the repository.
[REQ-402] WHEN the databases page or any desktop-access content is published, THEN its status label SHALL have been confirmed against the code and tests in `crates/database` and `bins/pathward-desktop`.

### Drift checks

#### User Story: As a maintainer, I want every concrete claim a page makes about the software to be checked against the code, so that the docs stay honest as the code changes.

[REQ-403] WHEN a documentation page names a `PATHWARD_*` environment variable, THEN the documentation test suite SHALL verify that the code reads that variable.
[REQ-404] WHEN a documentation page names an auth API route, THEN the documentation test suite SHALL verify that the route exists in the server's route table.
[REQ-405] WHEN a documentation page shows a `pathwardctl`, `pathward` or `pathward-server` command line, THEN the documentation test suite SHALL verify that the corresponding parser accepts it.
[REQ-406] The drift checks SHALL derive their expected values from the real code surface rather than from a hand-maintained list.
[REQ-407] A documentation page SHALL NOT claim to be drift-checked unless a test in the workspace reads that page.

### Published site

#### User Story: As a reader, I want a navigable, searchable documentation site, so that I can browse Pathwarden documentation the way I browse other products' docs.

[REQ-408] The documentation SHALL be built into a static site with mdBook, using `docs/SUMMARY.md` as the navigation.
[REQ-409] The published site SHALL provide full-text search.
[REQ-410] Each published page SHALL link to its source file on GitHub.
[REQ-411] Documentation pages SHALL NOT use generator-only syntax that renders incorrectly on github.com.
[REQ-412] WHEN a pull request changes files under `docs/`, THEN CI SHALL build the site and run the documentation test suite.
[REQ-413] WHEN a commit lands on `main`, THEN CI SHALL publish the built site to GitHub Pages.
[REQ-414] The CI workflow SHALL pin every third-party action by commit SHA.
[REQ-415] The CI workflow SHALL pin the mdBook version and verify its download checksum.
[REQ-416] Built site output SHALL NOT be committed to the repository.

### Private material

#### User Story: As the project owner, I want internal business and assessment documents kept out of the public repository, so that the documentation only publishes what is meant to be public.

[REQ-417] The public documentation SHALL NOT include business, pricing, launch, gameplan, competitive-evaluation or internal-assessment documents.
[REQ-418] WHEN Canon, specs or documentation cite a private document, THEN the citation SHALL name it as a private source without a link.
[REQ-419] IF a tracked file in the repository has the path of a document purged on 2026-12-16, THEN the documentation test suite SHALL fail and name the file.

### Verification

#### User Story: As the project owner, I want each phase of the restructure to be shown to work before the next starts, so that the documentation is never left half-moved.

[REQ-420] WHEN each restructure phase is complete, THEN `cargo test --workspace` SHALL pass.
[REQ-421] WHEN each restructure phase is complete, THEN `cargo clippy --workspace --all-targets -- -D warnings` SHALL pass.
[REQ-422] WHEN each restructure phase is complete, THEN `scripts/check-no-panic.sh` SHALL pass.
[REQ-423] WHEN each restructure phase is complete, THEN `pyra gate .` SHALL report no blocking findings.
[REQ-424] Test code added for the documentation checks SHALL NOT use `unwrap`, `expect` or `panic!` outside `#[cfg(test)]` modules.

## Success Metrics

- A reader unfamiliar with Pathwarden completes the five Get Started steps on a disposable cluster without maintainer help. They record both the allowed and the denied result for each step.
- There are zero broken relative links and zero unlisted pages, enforced in CI.
- Every capability page carries a status label, and every label other than Not available links to evidence.
- The CLI, environment-variable and route references have no hand-maintained entries.
- No file under `docs/` carries a work-package name.

## Risks

- **A large file move strands links.** This is mitigated by the link-integrity and SUMMARY checks (REQ-346, REQ-347, REQ-350, REQ-351), which must land in the same change as the first move.
- **GitHub-style alerts render differently in mdBook.** The design must choose and pin a rendering approach and test it.
- **Splitting the admin guide can lose content or claims.** The design should account for every section of the old guide in the new pages.
- **Status labels can overstate maturity.** REQ-400 and REQ-401 bind each label to evidence. Unverified capabilities are labeled Preview or Not available.
- **Private material can be reintroduced.** REQ-419 guards the purged paths. Broader content review remains a human responsibility.

## Assumptions

- GitHub Pages is available for the public `path-warden/pathwarden` repository. The project owner enables it once, with GitHub Actions as the source.
- The initial site URL is the default Pages URL. A custom domain is a later decision.
- The docs-as-product requirements (`OKF-VH63BPJ4MQJ8`) remain in force except where superseded above. Its threat-model, admin-guide content and drift-check requirements still apply to the restructured pages.
- The supply-chain requirements (`OKF-S6BQCE09D07J`, `OKF-M0WGN0HK9J43`) govern the new CI workflow.

## Related Requirements

- OKF-M0WGN0HK9J43
- OKF-N28S78XR39KB
- OKF-S6BQCE09D07J
- OKF-VH63BPJ4MQJ8

