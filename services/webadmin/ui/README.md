# pathwarden admin console (frontend)

The console UI is a small, dependency-free, framework-free bundle in `dist/` — the same shape Svelte
compiles to (tiny vanilla JS), kept hand-authored so the embedded payload stays minimal and the
single-binary build needs no Node toolchain. **`dist/` is the canonical source of the UI** (there is
no separate framework source that compiles to it).

## Files

- `dist/index.html` — SPA shell.
- `dist/app.js` — the application: API client (session + CSRF), router, and every view.
- `dist/app.css` — styles.
- `dist/util.js` — pure helpers (cookie parsing, CSRF/mutation logic), unit-tested.

## Embedding

`dist/` is embedded into the `pw-webadmin` binary at compile time via `rust-embed`
(`#[folder = "ui/dist"]`) and served under `/web/admin` on the proxy public ingress. Editing files in
`dist/` and rebuilding the crate is all that is required — `cargo build` needs no Node.

## Tests

```
npm test     # node --test over ui/test (pure-helper unit tests)
```

## API client conventions

- Session is a cookie (`pathward_session`); requests use `credentials: same-origin`.
- Mutations send the CSRF double-submit header `X-CSRF-Token` read from the non-`HttpOnly` `csrf`
  cookie (bootstrapped by `GET /admin/v1/session`).
- `401` routes to `/web/login`; `403` renders the "insufficient privileges" screen.
- The dashboard polls `/admin/v1/overview` every 5s; other views fetch on navigation.

## Views

dashboard · relays · host agents · pathways (terminate) · connectors · roles (create/edit/delete) ·
web users (create/edit/delete) · users/groups (SCIM create/delete + role binding) · configuration
(runtime-mutable edit + pending-restart) · audit log · locks (create/delete).
