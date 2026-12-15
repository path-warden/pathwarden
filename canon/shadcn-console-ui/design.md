---
schema_version: 1
id: OKF-7WDTPFB40AAC
type: design
---

# Design Document

## Context

The pathwarden admin console UI is today a hand-authored, framework-free vanilla-JS bundle
(`services/webadmin/ui/dist/`, ≈470 lines of `app.js` + 83 lines of CSS) embedded into the
`pw-webadmin` binary via rust-embed and served under `/web/admin`. It works but is tedious to
extend: every component (tables, dialogs, forms, toasts) is built by hand, there is no design
system, no dark mode, and no charting. The login and portal pages are also server-rendered HTML
strings produced directly in `pw-webadmin/src/web.rs`, separate from the console's own styling.

This feature re-platforms the browser UI onto a **SvelteKit (adapter-static, SPA mode)**
application using **shadcn-svelte** + Tailwind, with light/dark theming, a green primary,
self-hosted **Inter**, **@tanstack/svelte-table** tables, and **lightweight-charts** charts. The
login and portal pages are folded into the same SPA so there is one themed app from sign-in
onward. This reverses the prior "vanilla bundle is canonical, no Node build" decision: building
the UI now requires a Node toolchain, while the single self-contained, offline-capable binary at
**runtime** remains a hard constraint — the compiled static assets are still embedded with
rust-embed and served from the single `pw-webadmin` binary, offline, with no Node server at
runtime. The `/admin/v1/*` console API is untouched; only the `/web` build and the `/web` auth
surface change.

## User Need

Developers extending the console need a real Svelte + shadcn-svelte component system so they can
build views from accessible, consistent, ready-made components instead of hand-writing DOM, and
maintainers need a reproducible build/CI pipeline that catches frontend breakage. Console users
need light and dark themes with a persisted toggle, a green brand-consistent primary color, the
self-hosted Inter typeface, capable sortable/filterable/paginated data tables, and time-series
dashboard charts — all without losing any current console capability, and without weakening the
existing session/CSRF/SSO security model or the console's single-binary, offline-capable
deployment.

## Design

### Affected areas

```
services/webadmin/
  ui/                         # becomes a SvelteKit project (was: hand-authored dist/)
    src/                      # routes, lib/components (shadcn), lib/api, lib/theme
    static/                   # favicon etc.
    build/                    # adapter-static output → embedded by rust-embed (committed)
    package.json, svelte.config.js, vite.config.ts, tailwind config, components.json
  src/
    assets.rs                 # embed folder + mount prefix change (ui/build, /web)
    web.rs                    # login/portal HTML removed; JSON login, connectors endpoint, JSON logout
    lib.rs                    # security_headers: CSP strategy for SPA vs API
deploy/docker/Dockerfile      # add a Node build stage feeding the Rust build
scripts/ci.sh                 # frontend build + checks
```

### Architecture — serving model

```mermaid
flowchart TD
    B[Browser] -->|TLS http/1.1| PX[proxy ingress :8443]
    PX -->|ALPN http/1.1 → Web| WA[pw-webadmin web_app axum Router]
    subgraph WA[web_app axum Router under /web]
      direction TB
      SPA["SPA assets (rust-embed: ui/build)\n/web, /web/login, /web/admin/* → fallback index"]
      AUTH["/web/auth/login (POST, JSON)\n/web/auth/logout (POST)\n/web/sso/oidc/:name/login|callback\n/web/auth/connectors (GET, public)"]
      API["/admin/v1/* (session+admin+CSRF gated)"]
    end
    SPA -. client fetch .-> AUTH
    SPA -. client fetch (credentials, X-CSRF-Token) .-> API
```

Axum route precedence: explicit backend routes (`/web/auth/login` POST, `/web/auth/logout`,
`/web/sso/*`, `/web/auth/connectors`, all `/admin/v1/*`) are registered and match first; everything
else under `/web` falls through to the SPA asset handler, which serves the embedded file or the
SPA fallback document for client routes.

### Architecture — login / auth flow

```mermaid
sequenceDiagram
    participant U as Browser (SPA)
    participant W as pw-webadmin
    U->>W: GET /web/login  (SPA document + assets)
    U->>W: GET /web/auth/connectors  (public, secret-free)
    W-->>U: [{name, login_path}]  (renders SSO buttons)
    Note over U: Local login
    U->>W: POST /web/auth/login {username,password} (JSON)
    alt valid
      W-->>U: 204 + Set-Cookie pathward_session (HttpOnly)
      U->>W: GET /admin/v1/session (bootstraps csrf cookie, whoami)
      U->>U: client-route to /web/admin
    else invalid / throttled
      W-->>U: 401 / 429 {error}  (inline message)
    end
    Note over U: SSO (unchanged redirects)
    U->>W: GET /web/sso/oidc/{name}/login  (full navigation)
    W-->>U: 302 → IdP …callback… 302 → /web/admin + Set-Cookie
```

The local-login change is only the request/response encoding (form+302 → JSON+204/401); the
verification, rate limiting, session issuance, and cookie attributes are unchanged. SSO is
untouched (server-side redirects); the SPA just renders buttons that navigate to the existing
login route.

### Architecture — build/embed pipeline

```mermaid
flowchart LR
    SRC[ui/src + shadcn components] -->|vite build / svelte-kit| OUT[ui/build (static)]
    OUT -->|committed + rebuilt in Docker| EMB[rust-embed #folder=ui/build]
    EMB -->|cargo build| BIN[pw-webadmin binary]
```

### Components and Interfaces

- **SvelteKit application (`services/webadmin/ui`):** `@sveltejs/adapter-static`, `ssr = false`,
  `prerender = false`, `fallback: 'index.html'`, `kit.paths.base = '/web'`.
  - **Routing (`src/routes`):** `/` → portal; `/login` → themed login (local form + SSO buttons);
    `/admin/+layout.svelte` → console shell (sidebar nav, theme toggle, user menu, session guard);
    `/admin/+page` (dashboard) and `/admin/{relays,hosts,pathways,connectors,roles,webusers,users,
    config,audit,locks}` views.
  - **shadcn-svelte:** initialized via `components.json`; UI primitives vendored under
    `src/lib/components/ui/*` (button, table, dialog, dropdown-menu, input, label, card,
    sonner/toast, badge, tabs, sheet for mobile nav, etc.). Tailwind provides the styling layer.
  - **Theme (`src/lib/theme`)** using `mode-watcher`: light default from `prefers-color-scheme`,
    user toggle persisted to `localStorage`, `.dark` class on `<html>`; a readable theme store lets
    chart/table components react.
  - **API client (`src/lib/api.ts`)** ports today's `util.js` logic: `GET/POST/PUT/DELETE` against
    `/admin/v1` with `credentials: 'same-origin'`; on mutations reads the non-HttpOnly `csrf`
    cookie and sends `X-CSRF-Token`; `401` → `goto('/login')`; `403` → typed error rendered as
    "insufficient privileges"; `session()` hits `GET /admin/v1/session` to bootstrap the csrf
    cookie + whoami; an `auth.ts` helper wraps `POST /web/auth/login`, `POST /web/auth/logout`,
    `GET /web/auth/connectors`.
  - **DataTable (`src/lib/components/data-table`)** — reusable wrapper over
    `@tanstack/svelte-table` (sort + filter + page plugins) rendered with shadcn Table primitives;
    views supply column defs and rows; empty-state slot; used by every list view.
  - **MetricChart (`src/lib/components/metric-chart`)** — wraps `lightweight-charts`: creates a
    chart, applies a light/dark option set from the theme store, exposes `push(point)`; the
    dashboard accumulates polled `/admin/v1/overview`/`/metrics` values into a client-side series
    (the backend exposes point-in-time snapshots, so the time series is built over the session);
    graceful empty/loading state before the first point.
  - **Fonts:** `@fontsource/inter` (weights 400/500/600/700) imported in the root layout; Vite
    bundles the woff2 files as hashed assets served from the binary; Tailwind `fontFamily.sans` →
    Inter, with a system-sans fallback stack.
- **Backend changes (`pw-webadmin`):**
  - `assets.rs`: `CONSOLE_PREFIX` → `/web`; `#[folder = "ui/build"]`; `spa_fallback` strips the
    `web/` prefix, serves the embedded asset or the SvelteKit fallback document for client routes;
    add `woff2`/`woff`/`json`/`webmanifest` to the MIME map. Cache: hashed `_app/immutable/*`
    immutable; the fallback document `no-cache`.
  - `web.rs`: remove `login_page`/`portal` HTML and the `LOGIN_PAGE`/`PORTAL_PAGE` constants
    (now SPA routes). `POST /web/auth/login` accepts JSON `{username,password}`, keeps the
    rate-limit → verify → `sessions.issue` path, returns `204 No Content` + `Set-Cookie
    pathward_session` on success, `401`/`429`/`503` with `{error}` JSON on failure (form support
    dropped). `POST /web/auth/logout` revokes the session, clears the cookie, returns `204`. New
    `GET /web/auth/connectors` (public, secret-free) returns `[{name, login_path}]` for the SPA to
    render SSO buttons. `GET /web/sso/oidc/:name/{login,callback}` is unchanged; callback still
    302s to `/web/admin`. `web_app` drops the `GET /web/login` and `GET /web`/`GET /web/` HTML
    routes; those now fall through to the SPA fallback.
  - `lib.rs` `security_headers`: CSP becomes content-aware (SPA document vs `/admin/v1` JSON) —
    see Constraints.
- **Build/CI integration:** `deploy/docker/Dockerfile` adds a `frontend` stage on
  `node:22-bookworm-slim` (`npm ci` + `npm run build` in `services/webadmin/ui` → `ui/build`); the
  Rust `builder` stage copies the workspace, then copies the built `ui/build` in before `cargo
  build`, so rust-embed embeds the freshly built SPA; the final image is unchanged
  (distroless-static, nonroot, single binary, no Node). `scripts/ci.sh` adds a frontend job
  (`npm ci`, `npm run build`, `npm run check`/`svelte-check`, `npm test`/vitest) and a sync check
  that rebuilds and runs `git diff --exit-code services/webadmin/ui/build` to ensure the committed
  output matches source.

### Data Models

**Build/embed contract:**

| Item | Value |
|---|---|
| SvelteKit adapter | `adapter-static`, `fallback: 'index.html'`, `ssr=false`, `prerender=false` |
| Base path | `/web` (`kit.paths.base`) |
| Build output dir | `services/webadmin/ui/build` |
| rust-embed folder | `ui/build` (relative to the `pw-webadmin` crate) |
| Committed? | Yes — `ui/build` is committed (Node-free `cargo build`); CI verifies it matches source |
| Git-ignored | `ui/node_modules`, `ui/.svelte-kit` |

**Auth endpoint shapes** (the only backend contract change — `/web` only; `/admin/v1/*` shapes are
unchanged, and the csrf cookie is still bootstrapped by `GET /admin/v1/session`):

| Endpoint | Method | Request | Success | Failure |
|---|---|---|---|---|
| `/web/login` | POST | `{username,password}` JSON | `204` + `Set-Cookie pathward_session` | `401`/`429`/`503` `{error}` |
| `/web/logout` | POST | — (session cookie) | `204` + cleared cookie | `204` (idempotent) |
| `/web/auth/connectors` | GET | — (public) | `200 [{name,login_path}]` | `200 []` |
| `/web/sso/oidc/:name/login` | GET | — | `302` → IdP | `404`/`503` |
| `/web/sso/oidc/:name/callback` | GET | `?code&state` | `302` → `/web/admin` + cookie | `403` |

**Theme tokens (`src/app.css`)**: shadcn CSS variables; `:root` (light) and `.dark` (dark) blocks.
`--primary`/`--ring` set to a green (e.g. green-600 light, green-500 dark); `--destructive` stays
red; chart palette derives from the theme; `--font-sans` → Inter.

### Error Handling

- **401/403** handled in the API client (redirect to `/login` / render an "insufficient
  privileges" state).
- **Login failures** render inline (no `alert`); mutation results use shadcn toasts.
- **Missing embed folder** → rust-embed yields no `index.html`; `assets.rs` returns a clear
  `500/"console assets not built"` and a CI check fails the build early.

## Constraints

- **Runtime contract is unchanged and non-negotiable:** the compiled static assets must still be
  embedded with rust-embed and served from the single `pw-webadmin` binary, fully offline, with no
  Node server or external/CDN asset (fonts, scripts, styles, icons) at runtime; only the **build**
  now requires a Node toolchain, and that toolchain must exist only in a build stage of the
  container image (the final image stays distroless-static, nonroot, single-binary).
- **`/admin/v1/*` is out of scope:** the console API contract is unchanged; the only backend
  contract change is the `/web` auth surface (login/logout/connectors encoding).
- **CSP split is required and is the most intricate part of the change:** the current
  `default-src 'self'; frame-ancestors 'none'` header blocks SvelteKit's inline bootstrap script
  and components' inline `style` attributes. SvelteKit is configured with `kit.csp = { mode:
  'hash', directives: { 'default-src': ['self'], 'script-src': ['self'], 'style-src': ['self',
  'unsafe-inline'], 'font-src': ['self'], 'img-src': ['self','data:'], 'connect-src': ['self'],
  'object-src': ['none'], 'base-uri': ['self'] } }` so SvelteKit hash-pins its inline bootstrap
  script via a `<meta>` CSP injected at build time (no blanket `'unsafe-inline'` for scripts). The
  Rust server stops sending a `content-security-policy` header on SPA document/asset responses
  (the document's meta CSP governs) but keeps `X-Content-Type-Options`, `Referrer-Policy`, and
  `X-Frame-Options: DENY` (meta CSP cannot express `frame-ancestors`). The Rust server keeps the
  strict CSP header (`default-src 'self'; frame-ancestors 'none'`) on `/admin/v1/*` JSON
  responses. `'style-src': 'unsafe-inline'` is accepted (inline styles are low-risk and required by
  positioned components/charts); scripts are never given `'unsafe-inline'`.
- **Security model must be preserved exactly:** session cookie (`pathward_session`,
  `same-origin` credentials), CSRF double-submit (`X-CSRF-Token` from the non-HttpOnly `csrf`
  cookie), login rate limiting/throttling, OIDC SSO redirect flow, and "never display secrets"
  (join tokens, client secrets, password hashes) all carry over unchanged.
- **Committed build output can drift / bloats diffs** — mitigated by a CI `git diff --exit-code`
  sync check; reviewers are expected to ignore the generated `ui/build` dir.
- **Proxy bridge constraint:** the ingress proxy serves one request per TLS connection
  (HTTP/1.1, no keep-alive/h2), while SvelteKit code-splits into many chunks; this risks a slow
  first load (many TLS handshakes). Mitigation is to tune the Vite build toward fewer/larger
  chunks and rely on immutable caching for repeat loads; a deeper fix (proxy keep-alive/h2) is
  explicitly out of scope here.
- **New Node/npm supply-chain and build-time cost** — mitigated by `npm ci` with a committed
  lockfile and a pinned Node base image; the Node stage is build-only.
- **Binary size grows** by embedding a real SPA + self-hosted fonts versus the prior ~600-line
  vanilla bundle; considered low risk and acceptable for the value delivered.

## Rationale

- **SvelteKit `adapter-static` (SPA mode) over plain Svelte+Vite** was chosen as the canonical
  shadcn-svelte setup; it gives file-based routing for login/portal/console in one app and a clean
  static output for rust-embed.
- **Committing `ui/build`** preserves the existing Node-free `cargo build` pattern (matching the
  prior committed-bundle convention), backstopped by a CI sync check and a Docker rebuild for
  reproducibility.
- **CSP split (meta hash CSP for the SPA document, header CSP for the API)** keeps scripts
  hash-pinned without resorting to a blanket `'unsafe-inline'`.
- **A JSON login endpoint** was adopted because `adapter-static` cannot use SSR form actions, so
  local login must be a client fetch; this is judged low risk since it only changes the
  request/response encoding at `/web/login`, with security controls unchanged and tested.
- **Self-hosted Inter via `@fontsource`** guarantees offline operation with no CDN dependency,
  at the cost of added woff2 weight in the binary (mitigated by limiting to 4 weights and using
  immutable caching).

## Alternatives

- The design explicitly **reverses the prior "vanilla bundle is canonical, no Node build"
  decision** that governed the existing hand-authored `dist/` bundle; that status quo was rejected
  in favor of the shadcn-svelte/SvelteKit re-platform described here.
- **Plain Svelte + Vite** (without SvelteKit) was considered as a lighter-weight alternative to
  the chosen SvelteKit `adapter-static` SPA, but SvelteKit was selected as the canonical
  shadcn-svelte setup with built-in file-based routing.

## Accessibility

The console must be responsive (usable on a laptop down to a narrow window), leveraging
shadcn-svelte's responsive components (e.g. a `sheet` component for mobile navigation).
Interactive components (dialogs, menus, toggles) must be keyboard navigable and carry the
accessibility semantics shadcn-svelte provides out of the box. A visible focus indicator must be
present wherever focus moves, using the green focus ring. Both the light and dark themes must be
fully styled with legible contrast (no unstyled or invisible elements in either mode), and the
green primary's light/dark variants must both meet legible contrast against their backgrounds.

## Style Guidance

The console adopts shadcn-svelte's Tailwind-based design system with a **green** primary/accent
color (light- and dark-mode variants, applied via shadcn theme tokens to primary buttons, links,
active states, and focus rings), while semantic colors (success/destructive/warning) remain
distinct from the green primary so status meaning is not lost (destructive stays red). Theming
supports **light and dark modes**: the console follows `prefers-color-scheme` by default, offers
an immediate no-reload toggle, and persists the user's choice in local storage, taking precedence
over the system preference; charts and tables must also reflect the active theme. Typography uses
the self-hosted **Inter** typeface (weights 400/500/600/700 via `@fontsource/inter`, Tailwind
`fontFamily.sans`), falling back to a system sans-serif stack if Inter fails to load. Theme tokens
live in `src/app.css` as shadcn CSS variables under `:root` (light) and `.dark` (dark) blocks.

## Open Questions

TODO

## Related Requirements

- OKF-RJP04AMBN9HJ
