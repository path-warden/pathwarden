---
schema_version: 1
id: OKF-RJP04AMBN9HJ
type: requirement
---

# Requirements Document

## Problem

The pathwarden admin console UI (`services/webadmin/ui/dist/`) is today a hand-authored,
framework-free vanilla-JS bundle (≈470 lines of `app.js` + 83 lines of CSS) embedded into the
`pw-webadmin` binary via rust-embed and served under `/web/admin`. It works but is tedious to
extend: every component (tables, dialogs, forms, toasts) is built by hand, there is no design
system, no dark mode, and no charting. The login and portal pages are likewise server-rendered
HTML strings in `pw-webadmin/src/web.rs`, separate from the console's own styling, so there is no
single consistent, themed experience from sign-in onward.

The console needs a real component framework and design system (shadcn-svelte), light/dark
theming with a green brand color, a self-hosted Inter font, capable data tables
(`@tanstack/svelte-table`), and dashboard charts (`lightweight-charts`) — while preserving the
single, self-contained, offline-capable `pw-webadmin` binary at runtime and the existing
authentication, CSRF, and `/admin/v1/*` API contract unchanged. This reverses the prior "vanilla
bundle is canonical, no Node build" decision: building the UI will now require a Node toolchain,
even though the deployed binary itself must remain Node-free.

## Requirements

### Requirement 1 — Adopt shadcn-svelte as the console component framework

#### User Story: As a developer extending the console, I want a real Svelte + shadcn-svelte component system, so that I can build views from accessible, consistent, ready-made components instead of hand-writing DOM.

#### Acceptance Criteria

[REQ-001] WHEN the console frontend is built THEN it SHALL be a **SvelteKit** application configured with `adapter-static` in SPA mode (SSR disabled, a fallback entry document for client routing), using shadcn-svelte components and its Tailwind-based styling system.
[REQ-002] WHEN a shadcn-svelte component is needed THEN it SHALL be added through the shadcn-svelte workflow (components vendored into the source tree) rather than hand-reimplemented.
[REQ-003] WHEN the application is built THEN it SHALL produce static assets (HTML/JS/CSS/fonts) served as a client-side-routed SPA with **no server-side rendering at runtime** (no Node server in the deployed binary).
[REQ-004] WHEN the source tree is organized THEN the SvelteKit source SHALL live under `services/webadmin/ui/` and compile to the embed folder consumed by rust-embed.

### Requirement 2 — Preserve the single, self-contained, offline binary

#### User Story: As an operator, I want the console to keep shipping inside the one `pw-webadmin` binary with no external dependencies at runtime, so that deployment and air-gapped operation are unchanged.

#### Acceptance Criteria

[REQ-005] WHEN `pw-webadmin` is built THEN the compiled console assets SHALL be embedded via rust-embed and served from the binary, with no external web server or asset host required at runtime.
[REQ-006] WHEN the console loads in a browser THEN it SHALL NOT fetch any asset (fonts, scripts, styles, icons) from an external/CDN origin; all assets SHALL be served from the binary.
[REQ-007] WHEN the binary runs in an air-gapped environment THEN the console SHALL render and function fully (subject only to the user's browser).
[REQ-008] WHEN assets are served THEN the existing serving semantics SHALL be preserved: SPA fallback to the entry document for unknown client routes, long-lived caching for content-hashed assets, and `no-cache` for the entry document.

### Requirement 3 — Frontend build toolchain and embedding integration

#### User Story: As a developer, I want a clear, reproducible frontend build that feeds rust-embed, so that building the binary produces a console that matches the source.

#### Acceptance Criteria

[REQ-009] WHEN the frontend source changes THEN a documented single command (e.g. an npm build script) SHALL compile it to the rust-embed embed folder.
[REQ-010] WHEN `pw-webadmin` is compiled THEN rust-embed SHALL embed the current contents of the embed folder, and the crate SHALL still compile even if the embed folder was produced by an earlier build (i.e. the embed folder is the contract between the two toolchains).
[REQ-011] IF the embed folder is empty or missing THEN the build SHALL fail with a clear, actionable error (not silently ship an empty console).
[REQ-012] WHEN asset paths are emitted by the build THEN they SHALL resolve correctly under the `/web/admin` mount prefix (no absolute-root asset URLs that break under the prefix).

### Requirement 4 — Container image and CI integration

#### User Story: As a maintainer, I want the container image and CI to build the UI from source, so that images are reproducible and CI catches frontend breakage.

#### Acceptance Criteria

[REQ-013] WHEN the `pathward-server` container image is built THEN the build SHALL compile the frontend from source (a Node build stage) and make the resulting assets available to the Rust build, so the image is reproducible from source without relying on a developer's local machine state.
[REQ-014] WHEN the multi-stage image build runs THEN the final runtime image SHALL remain distroless-static, nonroot, single-binary (no Node runtime, no source) — the Node toolchain SHALL exist only in a build stage.
[REQ-015] WHEN CI runs THEN it SHALL build the frontend and fail if the frontend build fails (lint/compile), so a broken UI cannot merge.
[REQ-016] IF the repository policy is to commit built assets THEN CI SHALL verify the committed assets are in sync with the source (a rebuild produces no diff); IF the policy is to build on demand THEN the committed tree SHALL not require checked-in build output. (The design selects one policy and states it.)

### Requirement 5 — Light and dark mode

#### User Story: As a console user, I want light and dark themes with a toggle, so that I can use the console comfortably in different environments.

#### Acceptance Criteria

[REQ-017] WHEN the console first loads and the user has expressed no preference THEN it SHALL follow the operating system / browser color-scheme preference (`prefers-color-scheme`).
[REQ-018] WHEN the user toggles the theme THEN the console SHALL switch between light and dark immediately without a full reload.
[REQ-019] WHEN the user has chosen a theme THEN that choice SHALL persist across reloads and navigation (e.g. via local storage) and take precedence over the system preference.
[REQ-020] WHEN either theme is active THEN all console views and components SHALL be fully styled for that theme with legible contrast (no unstyled or invisible elements in either mode).
[REQ-021] WHEN the theme changes THEN charts and tables SHALL also reflect the active theme (no light-only chart on a dark page).

### Requirement 6 — Green color scheme

#### User Story: As a stakeholder, I want a green primary color scheme, so that the console matches the desired brand identity.

#### Acceptance Criteria

[REQ-022] WHEN the console renders THEN the primary/accent color SHALL be green, applied through the shadcn-svelte theme tokens (so primary buttons, links, active states, and focus rings are green).
[REQ-023] WHEN the green primary is applied THEN it SHALL have light- and dark-mode variants that both meet legible contrast against their backgrounds.
[REQ-024] WHEN a component conveys status (success/destructive/warning) THEN semantic colors SHALL remain distinct from the green primary (destructive is not green), so meaning is not lost.

### Requirement 7 — Inter font, self-hosted

#### User Story: As a user, I want the console to use the Inter typeface, served locally, so that typography is consistent and works offline.

#### Acceptance Criteria

[REQ-025] WHEN the console renders text THEN the primary UI font SHALL be Inter.
[REQ-026] WHEN font files are loaded THEN they SHALL be served from the binary (self-hosted, embedded), not from Google Fonts or any external CDN.
[REQ-027] IF the Inter font fails to load THEN the console SHALL fall back to a system sans-serif stack so text remains readable.
[REQ-028] WHEN fonts are embedded THEN only the needed weights/subsets SHALL be included to keep the embedded payload reasonable.

### Requirement 8 — Tables via @tanstack/svelte-table

#### User Story: As an admin, I want consistent, capable data tables, so that I can sort, filter, and page through relays, hosts, pathways, roles, users, audit events, etc.

#### Acceptance Criteria

[REQ-029] WHEN the console renders a data list (relays, host agents, pathways, connectors, roles, web users, users/groups, locks, audit log) THEN it SHALL use @tanstack/svelte-table for the table model, rendered with shadcn-svelte table components.
[REQ-030] WHEN a table has more rows than fit comfortably THEN it SHALL support client-side sorting and, for long lists (e.g. audit), filtering and/or pagination.
[REQ-031] WHEN a table row exposes an action (e.g. terminate pathway, delete role, create/delete lock) THEN that action SHALL be available from the row and SHALL call the same API endpoint as today.
[REQ-032] WHEN a table is empty THEN it SHALL render a clear empty state (not a blank area).

### Requirement 9 — Charts via lightweight-charts

#### User Story: As an operator, I want charts on the dashboard, so that I can see cluster metrics visually rather than as raw numbers.

#### Acceptance Criteria

[REQ-033] WHEN the dashboard renders metrics THEN it SHALL display at least one time-series chart using lightweight-charts (e.g. a counter/gauge from `/admin/v1/metrics` or `/admin/v1/overview`).
[REQ-034] WHEN the dashboard polls for updates THEN the chart SHALL update with new data points without a full reload.
[REQ-035] WHEN the active theme is dark or light THEN the chart's colors (background, grid, series) SHALL match the theme.
[REQ-036] IF metrics data is unavailable THEN the chart area SHALL show a graceful empty/loading state, not an error or blank canvas.

### Requirement 10 — Full feature parity with the current console

#### User Story: As an admin, I want every capability the current console has, so that the re-platform loses no functionality.

#### Acceptance Criteria

[REQ-037] WHEN the new console ships THEN it SHALL provide all current views: dashboard/overview, metrics, relays, host agents, pathways (with terminate), connectors, roles (create/edit/delete), web users (create/edit/delete), users & groups (SCIM create/delete + role binding), configuration (runtime-mutable edit + pending-restart), audit log, and locks (create/delete).
[REQ-038] WHEN the user navigates THEN client-side routing SHALL work under `/web` (login, portal, and the console under `/web/admin`) including deep links and browser back/forward, matching today's routing behavior.
[REQ-039] WHEN a mutation succeeds or fails THEN the user SHALL get clear feedback (e.g. a toast/inline message), at least at parity with today's `alert()`-based feedback.
[REQ-040] WHEN the dashboard is open THEN it SHALL poll `/admin/v1/overview` on the existing ~5s cadence.

### Requirement 11 — Preserve authentication, CSRF, and error handling

#### User Story: As a security-conscious operator, I want the new UI to keep the exact auth and CSRF behavior, so that the re-platform introduces no security regressions.

#### Acceptance Criteria

[REQ-041] WHEN the console makes API requests THEN it SHALL send the session cookie (`pathward_session`) with `same-origin` credentials, exactly as today.
[REQ-042] WHEN the console makes a mutating request (POST/PUT/DELETE) THEN it SHALL include the CSRF double-submit header `X-CSRF-Token` read from the non-`HttpOnly` `csrf` cookie (bootstrapped by `GET /admin/v1/session`).
[REQ-043] WHEN any API call returns `401` THEN the console SHALL redirect to `/web/login`.
[REQ-044] WHEN any API call returns `403` THEN the console SHALL render an "insufficient privileges" state.
[REQ-045] WHEN no secret/credential is rendered THEN the console SHALL continue to never display secrets (e.g. join tokens, client secrets, password hashes) — matching current behavior.
[REQ-046] WHEN the login/portal pages are shown THEN they SHALL be rendered by the same SPA and inherit its full styling and theme (green/Inter, light/dark) — they are part of the app, not separate server-rendered HTML (see Requirement 14).

### Requirement 14 — Re-platform login & portal into the SPA

#### User Story: As a user, I want the login and portal pages to look and behave like the rest of the console, so that there is one consistent, themed experience from sign-in onward.

#### Acceptance Criteria

[REQ-047] WHEN an unauthenticated user opens `/web` or `/web/admin/*` THEN the SPA SHALL present the themed login view (its assets are public/served without a session), and after successful login SHALL land the user in the console.
[REQ-048] WHEN the SPA is mounted THEN one SvelteKit app SHALL be served under `/web` covering login, portal, and console routes, with SPA fallback so deep links resolve to the app entry document.
[REQ-049] WHEN the user submits the local login form THEN the SPA SHALL authenticate by calling a backend endpoint from the client (no SSR form action), and on success a valid `pathward_session` cookie SHALL be established exactly as today; on failure the SPA SHALL show an inline error.
[REQ-050] WHEN the backend login endpoint is invoked THEN the existing security controls SHALL be preserved: login rate limiting/throttling, CSRF protection, no credential leakage, and the same session issuance semantics.
[REQ-051] WHEN OIDC SSO connectors are configured THEN the login view SHALL render a sign-in option per connector that initiates the existing server-side redirect flow (`/web/sso/oidc/{name}/login`), and the post-callback redirect SHALL return the user into the SPA with a session established.
[REQ-052] WHEN the user logs out THEN logout SHALL revoke the session via the existing mechanism and return the user to the themed login view.
[REQ-053] WHEN the login endpoints’ response shape changes to support the SPA THEN the change SHALL be limited to the `/web` auth surface; the `/admin/v1/*` console API SHALL remain unchanged.

### Requirement 12 — Accessibility and responsiveness

#### User Story: As any user, I want the console to be usable on different screen sizes and with assistive technology, so that it is broadly usable.

#### Acceptance Criteria

[REQ-054] WHEN the console renders THEN it SHALL be responsive (usable on a laptop down to a narrow window), leveraging shadcn-svelte's responsive components.
[REQ-055] WHEN interactive components are used (dialogs, menus, toggles) THEN they SHALL be keyboard navigable and carry the accessibility semantics shadcn-svelte provides.
[REQ-056] WHEN focus moves THEN a visible focus indicator SHALL be present (using the green focus ring).

### Requirement 13 — Frontend quality gates

#### User Story: As a maintainer, I want the frontend to have its own checks, so that regressions are caught before merge.

#### Acceptance Criteria

[REQ-057] WHEN the frontend is built THEN type-checking/compilation (e.g. `svelte-check`) SHALL pass with no errors.
[REQ-058] WHEN pure helper logic is present (CSRF header building, cookie parsing, formatting) THEN it SHALL retain unit tests at least at parity with today's `ui/test` coverage.
[REQ-059] WHEN CI runs THEN the frontend build + checks SHALL be part of the pipeline and block merge on failure.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

## Related Designs

- OKF-7WDTPFB40AAC
