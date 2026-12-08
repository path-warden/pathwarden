---
type: "Concept"
title: "Requirements Document"
description: "The pathwarden admin console UI (services/webadmin/ui/dist/) is today a handauthored, frameworkfree vanillaJS bundle (≈470 lines of app.js + 83 lines of CSS) embedded into the pw"
resource: "shadcn-console-ui/requirements.md"
tags:
  - "shadcn"
  - "console"
  - "requirements"
  - "document"
  - "introduction"
  - "scope"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document

> [!summary]
> WHEN the console frontend is built THEN it SHALL be a SvelteKit application configured with adapter-static in SPA mode (SSR disabled, a fallback entry document for client routing), using...

## Introduction

The pathwarden admin console UI (`services/webadmin/ui/dist/`) is today a hand-authored,
framework-free vanilla-JS bundle (≈470 lines of `app.js` + 83 lines of CSS) embedded into the
`pw-webadmin` binary via rust-embed and served under `/web/admin`. It works but is tedious to extend:
every component (tables, dialogs, forms, toasts) is built by hand, there is no design system, no
dark mode, and no charting.

This feature re-platforms that console onto **shadcn-svelte** as the component framework, giving the
console a real design system and a large library of ready-made, accessible components. Alongside it:

- **Light and dark mode** with a user toggle.
- A **green color scheme** as the primary brand color.
- The **Inter** font, self-hosted and embedded (no external CDN).
- **@tanstack/svelte-table** for all data tables (sorting/filtering/pagination).
- **lightweight-charts** for charts (dashboard metrics over time).

This **reverses the prior "vanilla bundle is canonical, no Node build" decision**. The console will
now have a Svelte + Vite + Tailwind source tree that compiles to static assets, which rust-embed
bakes into the binary. The single self-contained, offline-capable binary at **runtime** is a hard
constraint that must be preserved; the change is that **building** the UI now requires a Node
toolchain.

### Scope boundaries

- **Framework:** SvelteKit with `adapter-static` in SPA mode (client-side routing, no server-side
  rendering at runtime) — the canonical shadcn-svelte setup, producing static assets for rust-embed.
- **In scope:** one SvelteKit app served under `/web` that owns **login, portal, and the admin
  console** — every view rendered today — plus theming, fonts, tables, charts, and the
  build/embedding/CI integration. The server-rendered login/portal HTML in `pw-webadmin/src/web.rs`
  is **re-platformed into the SPA** so it inherits the app's styling and theme (Requirement 14).
- **Backend auth endpoints may be adapted** as needed to support an SPA client (e.g. a login endpoint
  the client can call and interpret), while preserving the security model unchanged (session cookie,
  CSRF, login rate limiting, OIDC SSO).
- **Out of scope:** changing the `/admin/v1/*` console API contract — the new UI consumes those
  endpoints unchanged.

## Requirements

### Requirement 1 — Adopt shadcn-svelte as the console component framework

**User Story:** As a developer extending the console, I want a real Svelte + shadcn-svelte component
system, so that I can build views from accessible, consistent, ready-made components instead of
hand-writing DOM.

#### Acceptance Criteria

1. WHEN the console frontend is built THEN it SHALL be a **SvelteKit** application configured with
   `adapter-static` in SPA mode (SSR disabled, a fallback entry document for client routing), using
   shadcn-svelte components and its Tailwind-based styling system.
2. WHEN a shadcn-svelte component is needed THEN it SHALL be added through the shadcn-svelte workflow
   (components vendored into the source tree) rather than hand-reimplemented.
3. WHEN the application is built THEN it SHALL produce static assets (HTML/JS/CSS/fonts) served as a
   client-side-routed SPA with **no server-side rendering at runtime** (no Node server in the
   deployed binary).
4. WHEN the source tree is organized THEN the SvelteKit source SHALL live under `services/webadmin/ui/`
   and compile to the embed folder consumed by rust-embed.

### Requirement 2 — Preserve the single, self-contained, offline binary

**User Story:** As an operator, I want the console to keep shipping inside the one `pw-webadmin`
binary with no external dependencies at runtime, so that deployment and air-gapped operation are
unchanged.

#### Acceptance Criteria

1. WHEN `pw-webadmin` is built THEN the compiled console assets SHALL be embedded via rust-embed and
   served from the binary, with no external web server or asset host required at runtime.
2. WHEN the console loads in a browser THEN it SHALL NOT fetch any asset (fonts, scripts, styles,
   icons) from an external/CDN origin; all assets SHALL be served from the binary.
3. WHEN the binary runs in an air-gapped environment THEN the console SHALL render and function fully
   (subject only to the user's browser).
4. WHEN assets are served THEN the existing serving semantics SHALL be preserved: SPA fallback to the
   entry document for unknown client routes, long-lived caching for content-hashed assets, and
   `no-cache` for the entry document.

### Requirement 3 — Frontend build toolchain and embedding integration

**User Story:** As a developer, I want a clear, reproducible frontend build that feeds rust-embed, so
that building the binary produces a console that matches the source.

#### Acceptance Criteria

1. WHEN the frontend source changes THEN a documented single command (e.g. an npm build script) SHALL
   compile it to the rust-embed embed folder.
2. WHEN `pw-webadmin` is compiled THEN rust-embed SHALL embed the current contents of the embed
   folder, and the crate SHALL still compile even if the embed folder was produced by an earlier
   build (i.e. the embed folder is the contract between the two toolchains).
3. IF the embed folder is empty or missing THEN the build SHALL fail with a clear, actionable error
   (not silently ship an empty console).
4. WHEN asset paths are emitted by the build THEN they SHALL resolve correctly under the `/web/admin`
   mount prefix (no absolute-root asset URLs that break under the prefix).

### Requirement 4 — Container image and CI integration

**User Story:** As a maintainer, I want the container image and CI to build the UI from source, so
that images are reproducible and CI catches frontend breakage.

#### Acceptance Criteria

1. WHEN the `pathward-server` container image is built THEN the build SHALL compile the frontend from
   source (a Node build stage) and make the resulting assets available to the Rust build, so the
   image is reproducible from source without relying on a developer's local machine state.
2. WHEN the multi-stage image build runs THEN the final runtime image SHALL remain
   distroless-static, nonroot, single-binary (no Node runtime, no source) — the Node toolchain
   SHALL exist only in a build stage.
3. WHEN CI runs THEN it SHALL build the frontend and fail if the frontend build fails (lint/compile),
   so a broken UI cannot merge.
4. IF the repository policy is to commit built assets THEN CI SHALL verify the committed assets are
   in sync with the source (a rebuild produces no diff); IF the policy is to build on demand THEN the
   committed tree SHALL not require checked-in build output. (The design selects one policy and
   states it.)

### Requirement 5 — Light and dark mode

**User Story:** As a console user, I want light and dark themes with a toggle, so that I can use the
console comfortably in different environments.

#### Acceptance Criteria

1. WHEN the console first loads and the user has expressed no preference THEN it SHALL follow the
   operating system / browser color-scheme preference (`prefers-color-scheme`).
2. WHEN the user toggles the theme THEN the console SHALL switch between light and dark immediately
   without a full reload.
3. WHEN the user has chosen a theme THEN that choice SHALL persist across reloads and navigation
   (e.g. via local storage) and take precedence over the system preference.
4. WHEN either theme is active THEN all console views and components SHALL be fully styled for that
   theme with legible contrast (no unstyled or invisible elements in either mode).
5. WHEN the theme changes THEN charts and tables SHALL also reflect the active theme (no light-only
   chart on a dark page).

### Requirement 6 — Green color scheme

**User Story:** As a stakeholder, I want a green primary color scheme, so that the console matches the
desired brand identity.

#### Acceptance Criteria

1. WHEN the console renders THEN the primary/accent color SHALL be green, applied through the
   shadcn-svelte theme tokens (so primary buttons, links, active states, and focus rings are green).
2. WHEN the green primary is applied THEN it SHALL have light- and dark-mode variants that both meet
   legible contrast against their backgrounds.
3. WHEN a component conveys status (success/destructive/warning) THEN semantic colors SHALL remain
   distinct from the green primary (destructive is not green), so meaning is not lost.

### Requirement 7 — Inter font, self-hosted

**User Story:** As a user, I want the console to use the Inter typeface, served locally, so that
typography is consistent and works offline.

#### Acceptance Criteria

1. WHEN the console renders text THEN the primary UI font SHALL be Inter.
2. WHEN font files are loaded THEN they SHALL be served from the binary (self-hosted, embedded), not
   from Google Fonts or any external CDN.
3. IF the Inter font fails to load THEN the console SHALL fall back to a system sans-serif stack so
   text remains readable.
4. WHEN fonts are embedded THEN only the needed weights/subsets SHALL be included to keep the
   embedded payload reasonable.

### Requirement 8 — Tables via @tanstack/svelte-table

**User Story:** As an admin, I want consistent, capable data tables, so that I can sort, filter, and
page through relays, hosts, pathways, roles, users, audit events, etc.

#### Acceptance Criteria

1. WHEN the console renders a data list (relays, host agents, pathways, connectors, roles, web users,
   users/groups, locks, audit log) THEN it SHALL use @tanstack/svelte-table for the table model,
   rendered with shadcn-svelte table components.
2. WHEN a table has more rows than fit comfortably THEN it SHALL support client-side sorting and, for
   long lists (e.g. audit), filtering and/or pagination.
3. WHEN a table row exposes an action (e.g. terminate pathway, delete role, create/delete lock) THEN
   that action SHALL be available from the row and SHALL call the same API endpoint as today.
4. WHEN a table is empty THEN it SHALL render a clear empty state (not a blank area).

### Requirement 9 — Charts via lightweight-charts

**User Story:** As an operator, I want charts on the dashboard, so that I can see cluster metrics
visually rather than as raw numbers.

#### Acceptance Criteria

1. WHEN the dashboard renders metrics THEN it SHALL display at least one time-series chart using
   lightweight-charts (e.g. a counter/gauge from `/admin/v1/metrics` or `/admin/v1/overview`).
2. WHEN the dashboard polls for updates THEN the chart SHALL update with new data points without a
   full reload.
3. WHEN the active theme is dark or light THEN the chart's colors (background, grid, series) SHALL
   match the theme.
4. IF metrics data is unavailable THEN the chart area SHALL show a graceful empty/loading state, not
   an error or blank canvas.

### Requirement 10 — Full feature parity with the current console

**User Story:** As an admin, I want every capability the current console has, so that the
re-platform loses no functionality.

#### Acceptance Criteria

1. WHEN the new console ships THEN it SHALL provide all current views: dashboard/overview, metrics,
   relays, host agents, pathways (with terminate), connectors, roles (create/edit/delete), web users
   (create/edit/delete), users & groups (SCIM create/delete + role binding), configuration
   (runtime-mutable edit + pending-restart), audit log, and locks (create/delete).
2. WHEN the user navigates THEN client-side routing SHALL work under `/web` (login, portal, and the
   console under `/web/admin`) including deep links and browser back/forward, matching today's
   routing behavior.
3. WHEN a mutation succeeds or fails THEN the user SHALL get clear feedback (e.g. a toast/inline
   message), at least at parity with today's `alert()`-based feedback.
4. WHEN the dashboard is open THEN it SHALL poll `/admin/v1/overview` on the existing ~5s cadence.

### Requirement 11 — Preserve authentication, CSRF, and error handling

**User Story:** As a security-conscious operator, I want the new UI to keep the exact auth and CSRF
behavior, so that the re-platform introduces no security regressions.

#### Acceptance Criteria

1. WHEN the console makes API requests THEN it SHALL send the session cookie (`pathward_session`)
   with `same-origin` credentials, exactly as today.
2. WHEN the console makes a mutating request (POST/PUT/DELETE) THEN it SHALL include the CSRF
   double-submit header `X-CSRF-Token` read from the non-`HttpOnly` `csrf` cookie (bootstrapped by
   `GET /admin/v1/session`).
3. WHEN any API call returns `401` THEN the console SHALL redirect to `/web/login`.
4. WHEN any API call returns `403` THEN the console SHALL render an "insufficient privileges" state.
5. WHEN no secret/credential is rendered THEN the console SHALL continue to never display secrets
   (e.g. join tokens, client secrets, password hashes) — matching current behavior.
6. WHEN the login/portal pages are shown THEN they SHALL be rendered by the same SPA and inherit its
   full styling and theme (green/Inter, light/dark) — they are part of the app, not separate
   server-rendered HTML (see Requirement 14).

### Requirement 14 — Re-platform login & portal into the SPA

**User Story:** As a user, I want the login and portal pages to look and behave like the rest of the
console, so that there is one consistent, themed experience from sign-in onward.

#### Acceptance Criteria

1. WHEN an unauthenticated user opens `/web` or `/web/admin/*` THEN the SPA SHALL present the themed
   login view (its assets are public/served without a session), and after successful login SHALL
   land the user in the console.
2. WHEN the SPA is mounted THEN one SvelteKit app SHALL be served under `/web` covering login,
   portal, and console routes, with SPA fallback so deep links resolve to the app entry document.
3. WHEN the user submits the local login form THEN the SPA SHALL authenticate by calling a backend
   endpoint from the client (no SSR form action), and on success a valid `pathward_session` cookie
   SHALL be established exactly as today; on failure the SPA SHALL show an inline error.
4. WHEN the backend login endpoint is invoked THEN the existing security controls SHALL be preserved:
   login rate limiting/throttling, CSRF protection, no credential leakage, and the same session
   issuance semantics.
5. WHEN OIDC SSO connectors are configured THEN the login view SHALL render a sign-in option per
   connector that initiates the existing server-side redirect flow (`/web/sso/oidc/{name}/login`),
   and the post-callback redirect SHALL return the user into the SPA with a session established.
6. WHEN the user logs out THEN logout SHALL revoke the session via the existing mechanism and return
   the user to the themed login view.
7. WHEN the login endpoints’ response shape changes to support the SPA THEN the change SHALL be
   limited to the `/web` auth surface; the `/admin/v1/*` console API SHALL remain unchanged.

### Requirement 12 — Accessibility and responsiveness

**User Story:** As any user, I want the console to be usable on different screen sizes and with
assistive technology, so that it is broadly usable.

#### Acceptance Criteria

1. WHEN the console renders THEN it SHALL be responsive (usable on a laptop down to a narrow window),
   leveraging shadcn-svelte's responsive components.
2. WHEN interactive components are used (dialogs, menus, toggles) THEN they SHALL be keyboard
   navigable and carry the accessibility semantics shadcn-svelte provides.
3. WHEN focus moves THEN a visible focus indicator SHALL be present (using the green focus ring).

### Requirement 13 — Frontend quality gates

**User Story:** As a maintainer, I want the frontend to have its own checks, so that regressions are
caught before merge.

#### Acceptance Criteria

1. WHEN the frontend is built THEN type-checking/compilation (e.g. `svelte-check`) SHALL pass with no
   errors.
2. WHEN pure helper logic is present (CSRF header building, cookie parsing, formatting) THEN it SHALL
   retain unit tests at least at parity with today's `ui/test` coverage.
3. WHEN CI runs THEN the frontend build + checks SHALL be part of the pipeline and block merge on
   failure.