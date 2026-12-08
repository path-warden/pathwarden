# Admin Console Completion

## Concepts (4)

- [[code-review-feedback-2026-06-26-12-06-39]] · API Reference, admin, console, completion, code, review, feedback
  One blocking security issue (unbounded request-body allocation from Content-Length) and six hardening items (login brute-force throttling, SCIM duplicate semantics, OIDC-discovery timeout, POST...

- [[design]] · API Reference, admin, console, completion, design, document, overview
  - security: every /admin/v1 and web-user route rejects non-admin/unauthenticated; no response contains a known secret marker; bootstrap password appears only in the one intended log line.

- [[tasks]] · API Reference, admin, console, completion, tasks, implementation, plan
  Web-user management API (pw-webadmin) - Admin-gated CRUD under the console router (inherits admin/CSRF middleware).

- [[requirements]] · API Reference, admin, console, completion, requirements, document, introduction
  The admin-web-ui feature delivered the admin console's surface area — a pw-webadmin Axum API, an embedded SPA, dynamic RBAC/role store, runtime config handle, metrics, and the proxy ingress bridge...

