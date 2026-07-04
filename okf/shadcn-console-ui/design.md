---
type: "API Reference"
title: "Design Document"
description: "This replatforms the pathwarden browser UI from a handauthored vanillaJS bundle (services/webadmin/ui/dist/) onto a SvelteKit (adapterstatic, SPA mode) application using shadcnsvel"
resource: "shadcn-console-ui/design.md"
tags:
  - "shadcn"
  - "console"
  - "design"
  - "document"
  - "overview"
  - "affected"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document

> [!summary]
> - DataTable (src/lib/components/data-table) — a reusable wrapper over @tanstack/svelte-table (sort + filter + page plugins) rendered with shadcn Table primitives; views supply column defs and rows.

## 1. Overview

This re-platforms the pathwarden browser UI from a hand-authored vanilla-JS bundle
(`services/webadmin/ui/dist/`) onto a **SvelteKit (adapter-static, SPA mode)** application using
**shadcn-svelte** + Tailwind, with light/dark theming, a green primary, self-hosted **Inter**,
**@tanstack/svelte-table** tables, and **lightweight-charts** charts. The login and portal pages —
today server-rendered HTML strings in `pw-webadmin/src/web.rs` — are folded into the same SPA so
there is one themed app from sign-in onward.

The runtime contract is unchanged: the compiled static assets are embedded with rust-embed and served
from the single `pw-webadmin` binary, offline, with no Node server at runtime. What changes is the
**build**: a Node toolchain now compiles the SPA to a static output folder that rust-embed embeds,
and the backend `/web` auth surface gains SPA-friendly (JSON) responses while keeping the security
model identical. The `/admin/v1/*` API is untouched.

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

## 2. Architecture

### 2.1 Serving model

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

Axum route precedence: explicit backend routes (`/web/auth/login` POST, `/web/auth/logout`, `/web/sso/*`,
`/web/auth/connectors`, all `/admin/v1/*`) are registered and match first; everything else under
`/web` falls through to the SPA asset handler, which serves the embedded file or the SPA fallback
document for client routes.

### 2.2 Login / auth flow (re-platformed)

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

The local-login change is **only** the request/response encoding (form+302 → JSON+204/401); the
verification, rate limiting, session issuance, and cookie attributes are unchanged. SSO is untouched
(server-side redirects); the SPA just renders buttons that navigate to the existing login route.

### 2.3 Frontend → embed → binary build pipeline

```mermaid
flowchart LR
    SRC[ui/src + shadcn components] -->|vite build / svelte-kit| OUT[ui/build (static)]
    OUT -->|committed + rebuilt in Docker| EMB[rust-embed #folder=ui/build]
    EMB -->|cargo build| BIN[pw-webadmin binary]
```

## 3. Components and Interfaces

### 3.1 SvelteKit application (`services/webadmin/ui`)

- **Framework:** SvelteKit + `@sveltejs/adapter-static`, `export const ssr = false` and
  `export const prerender = false` at the root, with `fallback: 'index.html'` so every client route
  resolves to the SPA entry. `kit.paths.base = '/web'` so routes/assets live under the serving mount.
- **Routing (`src/routes`):**
  - `/` → portal (the `/web` landing: links into console, logout).
  - `/login` → themed login view (local form + SSO buttons).
  - `/admin/+layout.svelte` → console shell (sidebar nav, theme toggle, user menu); guards on session.
  - `/admin/+page` (dashboard) and `/admin/{relays,hosts,pathways,connectors,roles,webusers,users,config,audit,locks}` views.
- **shadcn-svelte:** initialized via `components.json`; UI primitives vendored under
  `src/lib/components/ui/*` (button, table, dialog, dropdown-menu, input, label, card, sonner/toast,
  badge, tabs, sheet for mobile nav, etc.). Tailwind provides the styling layer.
- **Theme (`src/lib/theme`)** using `mode-watcher`: light default from `prefers-color-scheme`,
  user toggle persisted to `localStorage`, `.dark` class on `<html>`. Theme store is readable so the
  chart/table components can react.
- **API client (`src/lib/api.ts`)** — ports today's `util.js` logic:
  - `GET/POST/PUT/DELETE` against `/admin/v1`, `credentials: 'same-origin'`.
  - On mutations, read the non-HttpOnly `csrf` cookie and send `X-CSRF-Token`.
  - `401` → `goto('/login')`; `403` → throw a typed error the layout renders as "insufficient
    privileges".
  - A `session()` call hits `GET /admin/v1/session` to bootstrap the csrf cookie + whoami.
  - An `auth.ts` helper for `POST /web/auth/login`, `POST /web/auth/logout`, `GET /web/auth/connectors`.
- **DataTable (`src/lib/components/data-table`)** — a reusable wrapper over **@tanstack/svelte-table**
  (sort + filter + page plugins) rendered with shadcn Table primitives; views supply column defs and
  rows. Empty-state slot. Used by every list view.
- **MetricChart (`src/lib/components/metric-chart`)** — wraps **lightweight-charts**: creates a chart,
  applies a light/dark option set from the theme store, exposes `push(point)`; the dashboard
  accumulates polled `/admin/v1/overview`|`/metrics` values into a client-side series (the backend
  exposes point-in-time snapshots, so the time series is built over the session). Graceful
  empty/loading state before the first point.
- **Fonts:** `@fontsource/inter` (weights 400/500/600/700) imported in the root layout; Vite bundles
  the woff2 files as hashed assets served from the binary. Tailwind `fontFamily.sans` → Inter, with a
  system-sans fallback stack.

### 3.2 Backend changes (`pw-webadmin`)

- **`assets.rs`:** `CONSOLE_PREFIX` → `/web`; `#[folder = "ui/build"]`; `spa_fallback` strips the
  `web/` prefix, serves the embedded asset or the SvelteKit fallback document for client routes;
  add `woff2`/`woff`/`json`/`webmanifest` to the MIME map (woff2 already present). Cache: hashed
  `_app/immutable/*` immutable; the fallback document `no-cache`.
- **`web.rs`:**
  - Remove `login_page`/`portal` HTML and the `LOGIN_PAGE`/`PORTAL_PAGE` constants (now SPA routes).
  - `POST /web/auth/login`: accept JSON `{username,password}` (Axum `Json`), keep the rate-limit →
    verify → `sessions.issue` path, return `204 No Content` + `Set-Cookie pathward_session` on
    success; `401`/`429`/`503` with a small JSON `{error}` on failure. (Form support dropped — only
    the SPA calls it.)
  - `POST /web/auth/logout`: revoke session, clear cookie, return `204` (SPA navigates to `/login`).
  - **New** `GET /web/auth/connectors` (public, secret-free): returns `[{name, login_path}]` for the
    SPA to render SSO buttons (derived from the existing `ConnectorInfo`).
  - `GET /web/sso/oidc/:name/{login,callback}`: unchanged; callback still 302s to `/web/admin`.
  - `web_app`: drop the `GET /web/login` and `GET /web`/`GET /web/` HTML routes; those now fall
    through to the SPA fallback.
- **`lib.rs` `security_headers` (CSP):** see §5.

### 3.3 Build/CI integration

- **`deploy/docker/Dockerfile`:** add a `frontend` stage on `node:22-bookworm-slim`:
  `npm ci` + `npm run build` in `services/webadmin/ui` → `ui/build`. The Rust `builder` stage copies
  the workspace, then `COPY --from=frontend /src/services/webadmin/ui/build services/webadmin/ui/build`
  before `cargo build`, so rust-embed embeds the freshly built SPA. Final image is unchanged
  (distroless-static, nonroot, single binary; no Node).
- **`scripts/ci.sh`:** add a frontend job — `npm ci`, `npm run build`, `npm run check`
  (`svelte-check`), `npm test` (vitest) — and a **sync check**: rebuild and `git diff --exit-code
  services/webadmin/ui/build` to ensure the committed output matches source.

## 4. Data Models

### 4.1 Build/embed contract

| Item | Value |
|---|---|
| SvelteKit adapter | `adapter-static`, `fallback: 'index.html'`, `ssr=false`, `prerender=false` |
| Base path | `/web` (`kit.paths.base`) |
| Build output dir | `services/webadmin/ui/build` |
| rust-embed folder | `ui/build` (relative to the `pw-webadmin` crate) |
| Committed? | **Yes** — `ui/build` is committed (Node-free `cargo build`); CI verifies it matches source |
| Git-ignored | `ui/node_modules`, `ui/.svelte-kit` |

### 4.2 Auth endpoint shapes (the only backend contract change — `/web` only)

| Endpoint | Method | Request | Success | Failure |
|---|---|---|---|---|
| `/web/login` | POST | `{username,password}` JSON | `204` + `Set-Cookie pathward_session` | `401`/`429`/`503` `{error}` |
| `/web/logout` | POST | — (session cookie) | `204` + cleared cookie | `204` (idempotent) |
| `/web/auth/connectors` | GET | — (public) | `200 [{name,login_path}]` | `200 []` |
| `/web/sso/oidc/:name/login` | GET | — | `302` → IdP | `404`/`503` |
| `/web/sso/oidc/:name/callback` | GET | `?code&state` | `302` → `/web/admin` + cookie | `403` |

`/admin/v1/*` shapes are unchanged. The csrf cookie is still bootstrapped by `GET /admin/v1/session`.

### 4.3 Theme tokens (`src/app.css`)

shadcn CSS variables; `:root` (light) and `.dark` (dark) blocks. `--primary`/`--ring` set to a green
(e.g. green-600 light, green-500 dark); `--destructive` stays red; chart palette derives from the
theme. `--font-sans` → Inter.

## 5. Error Handling & Security Headers (CSP)

The current header `default-src 'self'; frame-ancestors 'none'` blocks two things a SvelteKit SPA
needs: SvelteKit's **inline bootstrap script** and components' **inline `style` attributes**. The
strategy:

- **SvelteKit owns the script/style CSP via hashes.** Configure `kit.csp = { mode: 'hash',
  directives: { 'default-src': ['self'], 'script-src': ['self'], 'style-src': ['self',
  'unsafe-inline'], 'font-src': ['self'], 'img-src': ['self','data:'], 'connect-src': ['self'],
  'object-src': ['none'], 'base-uri': ['self'] } }`. SvelteKit computes the hash of its inline
  bootstrap script and injects a `<meta http-equiv="content-security-policy">` into the document at
  build time, so scripts stay hash-pinned (no blanket `'unsafe-inline'` for scripts).
- **The Rust server stops sending a `content-security-policy` header on SPA document/asset
  responses** (the document's meta CSP governs), but **keeps** `X-Content-Type-Options`,
  `Referrer-Policy`, and **`X-Frame-Options: DENY`** (meta CSP cannot express `frame-ancestors`, so
  the header carries clickjacking protection).
- **The Rust server keeps the strict CSP header on `/admin/v1/*` (JSON) responses** — those carry no
  HTML/scripts, so `default-src 'self'; frame-ancestors 'none'` remains.
- `'style-src': 'unsafe-inline'` is accepted (inline styles are low-risk and required by positioned
  components/charts); scripts are NOT given `'unsafe-inline'`.

This split is implemented by making `security_headers` content-aware (HTML document vs `/admin/v1`
JSON). It is the main subtlety of the change and is called out as a risk (§7).

Other error handling:
- **401/403** handled in the API client (redirect / privileges screen) per Requirement 11.
- **Login failures** render inline (no `alert`); mutation results use shadcn toasts (Requirement 10.3).
- **Missing embed folder** → rust-embed yields no `index.html`; `assets.rs` returns a clear
  `500/"console assets not built"` and a `build.rs`/CI check fails the build early (Requirement 3.3).

## 6. Testing Strategy

1. **Frontend unit (vitest):** port `ui/test/util.test.js` to the new `src/lib/api` helpers — CSRF
   header building, cookie parsing, mutation detection, timestamp formatting — at ≥ current coverage
   (Requirement 13.2). Add tests for the login/logout/connectors client functions (mocked fetch).
2. **Type/compile check:** `svelte-check` must pass with zero errors (Requirement 13.1); `npm run
   build` must succeed.
3. **Component tests (should):** `@testing-library/svelte` for the login form (calls login client,
   shows inline error on 401) and the DataTable (renders rows, sorts, empty state).
4. **Rust tests (`pw-webadmin`):** update `assets.rs` tests for the `/web` mount + fallback +
   embedded `index.html`; add `web.rs` tests — JSON login success sets the session cookie and returns
   204, bad creds → 401, throttle → 429; `/web/auth/connectors` returns secret-free list; logout →
   204 + cleared cookie. Update CSP tests to assert: no CSP header on the SPA document, X-Frame-Options
   present, strict CSP retained on `/admin/v1`.
5. **CI sync check:** rebuild frontend → `git diff --exit-code ui/build` (Requirement 4.4).
6. **Manual/kind e2e:** load `/web` in a browser against the kind env, log in locally, exercise each
   view, toggle theme, confirm no external network requests (offline) and CSP has no violations.

## 7. Key Design Decisions, Risks & Mitigations

1. **SvelteKit adapter-static (SPA) over plain Svelte+Vite** — canonical shadcn-svelte setup; gives
   file-based routing for login/portal/console in one app and a clean static output for rust-embed.
2. **Commit `ui/build`** — preserves Node-free `cargo build` (matching the existing committed-bundle
   pattern), with a CI sync check + Docker rebuild for reproducibility. *Risk:* committed build
   output can drift / bloats diffs. *Mitigation:* CI `git diff --exit-code`; reviewers ignore the
   generated dir.
3. **CSP split (meta hash CSP for the SPA, header CSP for the API)** — keeps scripts hash-pinned
   without `'unsafe-inline'`. *Risk [Medium]:* the most intricate part; a SvelteKit upgrade could
   change inline-script emission. *Mitigation:* hash mode is version-stable for this; Rust tests
   assert the header policy; manual CSP-violation check in e2e.
4. **JSON login endpoint** — adapter-static cannot use SSR form actions, so local login is a client
   fetch. *Risk:* low; confined to `/web/login` encoding. Security controls unchanged and tested.
5. **Self-hosted Inter via @fontsource** — guarantees offline, no CDN (Requirement 2/7). *Risk:*
   adds woff2 weight to the binary. *Mitigation:* limit to 4 weights; immutable caching.
6. **Many chunks over an HTTP/1.1 close-per-request proxy bridge** — SvelteKit code-splits into many
   files; the proxy serves one request per TLS connection (no keep-alive/h2). *Risk [Medium]:* slow
   first load (many TLS handshakes). *Mitigation:* tune the Vite build toward fewer/larger chunks
   (limit manual splitting, raise inline thresholds), rely on immutable caching for repeat loads;
   browsers parallelize ~6 connections. Deeper fix (proxy keep-alive/h2) is out of scope.
7. **Node build toolchain + npm dependency surface** — new supply-chain and build-time cost.
   *Risk [Medium]:* slower image builds, dependency maintenance (shadcn-svelte/Tailwind churn).
   *Mitigation:* `npm ci` with a committed lockfile; pin the Node base image; the Node stage is
   build-only (not in the runtime image).
8. **Binary size grows** — embedding a real SPA + fonts is larger than the 600-line vanilla bundle.
   *Risk:* low; still small in absolute terms and acceptable for the value.