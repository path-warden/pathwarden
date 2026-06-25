# pathwarden admin console (frontend)

Svelte single-page app for the pathwarden admin console. It talks exclusively to the `/admin/v1/*`
JSON API exposed by `pw-webadmin` and is served under `/web/admin` on the proxy public ingress.

## Build → embed

```
npm ci
npm run build      # Vite + Svelte → ui/dist/
```

`ui/dist/` is embedded into the `pw-webadmin` binary at compile time via `rust-embed`
(`#[folder = "ui/dist"]`). Per the design decision in `specs/admin-web-ui/design.md`, **`ui/dist` is
committed** so `cargo build` never requires Node; CI rebuilds it from these sources and verifies it
is in sync.

> The committed `ui/dist/` bundle is a dependency-free, framework-free build of this console
> (`index.html` + `app.js` + `app.css`) — the same shape Svelte compiles to (tiny vanilla JS). The
> `src/` tree is the maintained Svelte source; `npm run build` regenerates `dist/`.

## API client conventions

- Session is a cookie (`pathward_session`); the API client sends it with `credentials: same-origin`.
- Mutations send the CSRF double-submit header `X-CSRF-Token` read from the non-`HttpOnly` `csrf`
  cookie.
- `401` routes to `/web/login`; `403` renders the "insufficient privileges" screen.
- The dashboard polls `/admin/v1/overview` every 5s; other views fetch on navigation.

## Views

dashboard · relays · host agents · pathways (terminate) · connectors · roles (create/edit/delete) ·
users/groups (read) · configuration (runtime-mutable edit + pending-restart) · audit log.
