---
type: "API Reference"
title: "Implementation Plan"
description: "Sequenced so the toolchain + embed contract land first (and stay verifiable), then the shared frontend primitives, then view parity, then the backend auth/serving/CSP changes, then"
resource: "shadcn-console-ui/tasks.md"
tags:
  - "shadcn"
  - "console"
  - "tasks"
  - "implementation"
  - "plan"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan

> [!summary]
> Sequenced so the toolchain + embed contract land first (and stay verifiable), then the shared frontend primitives, then view parity, then the backend auth/serving/CSP changes, then build/CI...

Sequenced so the toolchain + embed contract land first (and stay verifiable), then the shared
frontend primitives, then view parity, then the backend auth/serving/CSP changes, then build/CI
integration and end-to-end verification. The old `ui/dist` bundle is replaced by the SvelteKit
project under `services/webadmin/ui/`.

- [x] 1. Scaffold the SvelteKit + shadcn-svelte project and the build→embed contract
  - References: Requirement 1, 2, 3, 6, 7
  - [x] 1.1 Initialize a SvelteKit project in `services/webadmin/ui/` with `@sveltejs/adapter-static` (`fallback: 'index.html'`, output dir `build`), root `+layout.ts` setting `ssr=false`/`prerender=false`, and `kit.paths.base = '/web'`. Add `.gitignore` for `node_modules`/`.svelte-kit` (commit `build`). (R1.1, R1.3, R1.4)
  - [x] 1.2 Add Tailwind + shadcn-svelte (`components.json`), and the green theme tokens in `src/app.css` (`:root` light + `.dark` dark, `--primary`/`--ring` green, `--destructive` red). (R1.1, R1.2, R6.1, R6.2, R6.3)
  - [x] 1.3 Add `@fontsource/inter` (weights 400/500/600/700) imported in the root layout; set Tailwind `fontFamily.sans` to Inter with a system fallback. Confirm fonts bundle as local hashed assets (no CDN). (R7.1, R7.2, R7.3, R7.4)
  - [x] 1.4 Configure `kit.csp` in `mode: 'hash'` with the directives from the design (script-src self, style-src self+unsafe-inline, font/img/connect self, object-src none). (R2.2, design §5)
  - [x] 1.5 Add npm scripts (`build`, `check`, `test`, `dev`) and verify `npm run build` emits to `ui/build` with assets pathed under `/web`. (R3.1, R3.4)

- [x] 2. API client and pure helpers (with tests)
  - References: Requirement 11, 13
  - [x] 2.1 Implement `src/lib/api.ts`: `/admin/v1` fetch wrapper with `credentials: 'same-origin'`, CSRF `X-CSRF-Token` from the `csrf` cookie on mutations, `401→goto('/login')`, `403→typed error`, and a `session()` call to `GET /admin/v1/session`. (R11.1, R11.2, R11.3, R11.4)
  - [x] 2.2 Implement `src/lib/auth.ts`: `login()` → `POST /web/login` (JSON), `logout()` → `POST /web/logout`, `connectors()` → `GET /web/auth/connectors`. (R14.3, R14.5, R14.6)
  - [x] 2.3 Port `ui/test/util.test.js` to vitest covering cookie parsing, CSRF/mutation header logic, and timestamp formatting at ≥ current coverage; add tests for `login`/`logout`/`connectors` with mocked fetch. (R13.2)

- [x] 3. Theme (light/dark) wiring
  - References: Requirement 5
  - [x] 3.1 Add `mode-watcher` and a theme store: system default via `prefers-color-scheme`, user toggle, persisted to `localStorage` taking precedence; apply `.dark` on `<html>`. (R5.1, R5.2, R5.3)
  - [x] 3.2 Add a theme-toggle control to the console shell; expose the active theme so chart/table components can react. (R5.2, R5.5)

- [x] 4. App shell, routing, and auth guard
  - References: Requirement 10, 11, 12, 14
  - [x] 4.1 Build the console layout `src/routes/admin/+layout.svelte` (sidebar nav, theme toggle, user menu, mobile sheet), guarding on `session()` and rendering an "insufficient privileges" state on 403. (R10.2, R11.4, R12.1, R12.2)
  - [x] 4.2 Build the portal route `src/routes/+page.svelte` (links into console + logout) and ensure deep links / back-forward work under `/web` with the SPA fallback. (R10.2, R14.2)

- [x] 5. Reusable DataTable (@tanstack/svelte-table + shadcn)
  - References: Requirement 8
  - [x] 5.1 Implement `src/lib/components/data-table` wrapping @tanstack/svelte-table (sort + filter + page plugins) with shadcn Table primitives, column-def + row props, row-action slot, and an empty state. (R8.1, R8.2, R8.3, R8.4)

- [x] 6. MetricChart (lightweight-charts)
  - References: Requirement 9
  - [x] 6.1 Implement `src/lib/components/metric-chart` wrapping lightweight-charts: theme-aware options from the theme store, `push(point)` to append, and an empty/loading state before the first point. (R9.1, R9.3, R9.4)

- [x] 7. Console views — feature parity
  - References: Requirement 8, 9, 10, 11
  - [x] 7.1 Dashboard `src/routes/admin/+page.svelte`: poll `/admin/v1/overview` every ~5s, show summary cards, and a lightweight-charts time series accumulated from polled metrics. (R9.1, R9.2, R10.1, R10.4)
  - [x] 7.2 Read-only list views via DataTable: relays (`/relays`), host agents (`/hosts`), connectors (`/connectors`). (R8.1, R10.1)
  - [x] 7.3 Pathways view with terminate action (`DELETE /pathways/:id`). (R8.3, R10.1)
  - [x] 7.4 Roles view: list + create/edit/delete (`/roles`, `/roles/:name`). (R10.1, R10.3)
  - [x] 7.5 Web users view: list + create/edit(reset password)/delete (`/webusers`, `/webusers/:name`). (R10.1, R10.3, R11.5)
  - [x] 7.6 Users & groups view: SCIM create/delete users & groups + group role binding (`/users`, `/groups`, `/groups/:name/binding`). (R10.1, R10.3)
  - [x] 7.7 Configuration view: runtime-mutable edit + pending-restart display (`/config`). (R10.1, R10.3)
  - [x] 7.8 Audit log view: DataTable with filtering/pagination (`/audit`); Locks view: list + create/delete (`/locks`, `/locks/:target`). (R8.2, R10.1, R10.3)
  - [x] 7.9 Replace `alert()`-style feedback with shadcn toasts for all mutation results across views. (R10.3)

- [x] 8. Login view + SSO + logout (SPA)
  - References: Requirement 14, 11
  - [x] 8.1 Build `src/routes/login/+page.svelte`: themed local login form calling `auth.login()`, inline error on 401/429, redirect into `/admin` on success (then `session()` to bootstrap csrf). (R14.1, R14.3, R11.2)
  - [x] 8.2 Render an SSO sign-in button per connector from `auth.connectors()`, navigating to `/web/sso/oidc/{name}/login`; wire logout to `auth.logout()` then route to `/login`. (R14.5, R14.6)

- [x] 9. Backend — auth endpoints for the SPA (`pw-webadmin/src/web.rs`)
  - References: Requirement 14, 11
  - [x] 9.1 Change `POST /web/login` to accept JSON `{username,password}` and return `204` + `Set-Cookie pathward_session` on success, `401`/`429`/`503` `{error}` on failure; keep rate-limit, verify, and `sessions.issue` unchanged. (R14.3, R14.4, R14.7)
  - [x] 9.2 Change `POST /web/logout` to revoke + clear cookie + return `204`; remove the `GET /web/login`, `GET /web`, `GET /web/` HTML handlers and the `LOGIN_PAGE`/`PORTAL_PAGE` constants. (R14.6, R10.1)
  - [x] 9.3 Add public `GET /web/auth/connectors` returning secret-free `[{name, login_path}]`. (R14.5, R11.5)
  - [x] 9.4 Add/adjust Rust tests: JSON login success sets cookie + 204, bad creds 401, throttle 429; logout 204 + cleared cookie; connectors list is secret-free. (R13, R14.4)

- [x] 10. Backend — serve the SPA under `/web` (`pw-webadmin/src/assets.rs`)
  - References: Requirement 2, 3
  - [x] 10.1 Point rust-embed at `ui/build`, set `CONSOLE_PREFIX = "/web"`, update `spa_fallback` to strip `web/` and fall back to the SvelteKit entry document; extend the MIME map (woff/woff2/json/webmanifest). (R2.1, R2.4, R3.4)
  - [x] 10.2 Update `assets.rs` tests for the `/web` mount, asset content types, immutable caching for `_app/immutable/*`, and SPA fallback for unknown client routes; assert the embedded entry document is present (fail clearly if the embed folder is empty). (R3.2, R3.3)

- [x] 11. Backend — CSP strategy (`pw-webadmin/src/lib.rs`)
  - References: Requirement 2, 11
  - [x] 11.1 Make `security_headers` content-aware: omit the `content-security-policy` header on SPA document/asset responses (the meta CSP governs) while keeping `X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy`; retain the strict CSP header on `/admin/v1/*` JSON responses. (design §5, R2.2)
  - [x] 11.2 Add tests asserting: no CSP header on the SPA document, X-Frame-Options present everywhere, strict CSP retained on `/admin/v1`. (R13)

- [x] 12. Build & CI integration
  - References: Requirement 4, 13
  - [x] 12.1 Add a `frontend` Node build stage to `deploy/docker/Dockerfile` (`npm ci` + `npm run build`) and `COPY --from=frontend` the `ui/build` into the Rust builder before `cargo build`; keep the final image distroless-static/nonroot/single-binary. (R4.1, R4.2)
  - [x] 12.2 Add a frontend job to `scripts/ci.sh`: `npm ci`, `npm run build`, `npm run check` (svelte-check), `npm test` (vitest), then a sync check `git diff --exit-code services/webadmin/ui/build`. (R4.3, R4.4, R13.1, R13.3)

- [x] 13. End-to-end verification
  - References: Requirement 2, 5, 10, 11
  - [x] 13.1 Build the frontend, build `pw-webadmin`, and run the `pw-webadmin` test suite + workspace clippy + no-panic gate; fix any defects. (R13.1, R13.3)
  - [x] 13.2 Rebuild images and run the kind loop (`deploy/scripts/up.sh`), then manually verify in a browser: `/web` login (local + SSO buttons render), each console view loads via DataTable, the dashboard chart renders/updates, light/dark toggle works, and no external/CDN asset requests occur (offline). (R2.3, R5.4, R9.2, R10.1, R11.3)