# pathwarden admin console (frontend)

A **SvelteKit** single-page app (adapter-static, SPA mode) built with **shadcn-svelte** + Tailwind v4.
It is compiled to static assets in `build/` and embedded into the `pw-webadmin` binary via rust-embed
(`#[folder = "ui/build"]`), served under `/web` on the proxy public ingress. One app owns **login,
portal, and the admin console**; it talks to the existing `/admin/v1/*` API (session cookie + CSRF).

- **Stack:** SvelteKit · shadcn-svelte (vendored under `src/lib/components/ui`) · Tailwind v4 ·
  `@tanstack/table-core` (data tables) · `lightweight-charts` (dashboard) · `mode-watcher`
  (light/dark) · `svelte-sonner` (toasts) · self-hosted **Inter** via `@fontsource/inter`.
- **Theme:** green primary, light/dark, defined in `src/app.css` (shadcn CSS variables).
- **Offline:** no external/CDN assets — fonts, JS, CSS are all bundled and served from the binary.

## Commands

```
npm install        # or npm ci
npm run dev        # local dev server
npm run check      # svelte-check (type/compile)
npm test           # vitest unit tests (pure helpers + auth client)
npm run build      # → build/  (the rust-embed embed folder)
```

## Build → embed contract

`build/` is **committed** so `cargo build` needs no Node. After changing the UI, run `npm run build`
and commit `build/`. CI (`scripts/ci.sh`) rebuilds and runs `git diff --exit-code build/` to ensure
the committed output matches source. The container image rebuilds the SPA from source in a Node
stage (`deploy/docker/Dockerfile`), so images are reproducible regardless of local state.

## Layout

- `src/routes/` — `/` portal, `/login`, `/admin/*` console views (one file per view).
- `src/lib/api/` — `client.ts` (`/admin/v1` fetch + CSRF + 401/403), `auth.ts` (login/logout/connectors),
  `util.ts` (pure helpers, unit-tested), `types.ts`.
- `src/lib/components/` — `data-table.svelte` (generic table), `metric-chart.svelte`,
  `theme-toggle.svelte`, and the vendored shadcn primitives under `ui/`.

## CSP

`svelte.config.js` configures a hash-mode CSP emitted as a `<meta>` in the document (scripts
hash-pinned; styles allow inline). The Rust server omits the CSP *header* on SPA documents so the
meta governs, while keeping a strict header on `/admin/v1` JSON. See `pw-webadmin/src/lib.rs`.
