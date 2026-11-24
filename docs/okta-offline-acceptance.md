# Okta offline acceptance evidence

Scope: Pathwarden with synthetic users, two local relying-party replicas and disposable providers. The [operator runbook](okta-operations.md) gives the aggregate command and individual recovery lanes. No tenant credentials, recordings, or production requests are used. **Tenant interoperability: not run.**

## Result: A01–A07 passed offline

Run `20261124T211832Z-6080`, 2026-11-24 **21:18:32–21:25:45 UTC**. Isolation preflight passed before browser startup. Each lane used a disposable fixture; A01–A07 are not successive actions on one enrollment. Times below are lane completion times in UTC on that date.

| Case | Mode and completion time | Decisive observation |
|---|---|---|
| A01 — managed SSO cutover | `operator` 21:21:53 | Candidate login returned no credentials. Browser and CLI exercised publication, default selection and rollback; native login used the restored mapping. The independent administrator login remained usable. |
| A02 — login and assurance | `operator` 21:21:53; `issuers` 21:22:15; `saml-assurance` 21:23:30; `signed-callback` 21:24:02 | Org/custom OIDC and named device login passed. Browser checks covered signed plaintext and encrypted SAML on two replicas and fresh publish step-up. A duplicate signed callback was forbidden and produced neither a redirect nor a session cookie. |
| A03 — workforce sync | `workforce` 21:24:23; `scim-profile` 21:24:24; `scheduled` 21:25:09 | The SCIM client drove scoped Users and Groups. The issuer rejected the pre-denial credential after deactivation. The scheduled pull resumed an interrupted scan and detected suspension without a push; reopening SQLite preserved the denial. |
| A04 — faults and isolation | `transport-policy` 21:18:33; `faults` 21:25:13 | A cold client rejected a foreign-origin continuation. Both HTTPS providers counted **zero** token or resource requests before rejection; the same client then successfully read the enrolled app. A stale pull did not undo denial. SQLite recovery drained the late owned grant without deleting an ambiguous edge. |
| A05 — observe-only governance | `governance` 21:25:32 | The portal refused launch without confirmed access; self-review and out-of-scope review failed. Independent provider state and journal showed no governance writes. |
| A06 — consented app/group writes | `writes` 21:25:33 | Both decision versions were `2`; consent receipt hashes `e3cdbb2cea583e71` and `9c8d65fff18eeaf6`. Provider observed five writes: app grant and repair, group grant, then two scoped revokes. Final assignment sets equaled the starting sets, including unrelated and inherited access. |
| A07 — offboarding | `drain` 21:25:45 | Disable remained blocked until independent readback. Drain receipt hash `0a615fb1202105fa`, disabled revision `6`. Provider observed one grant and one revoke; final sets equaled baseline. After re-enrollment the issuer still denied the old identity and prior consent could not authorize a new grant. |

The scoped offline Clippy check passed with `--all-targets` for `pw-adminops`, `pw-auth`, `pw-webadmin`, `pw-okta-client`, `pw-scim` and `pathwardctl`. The repository Pyra gate exited successfully (0 errors, 361 warnings); relationship validation found 73 valid references, none broken and 18 orphaned artifacts.

## Inputs for this run

| Component | Local artifact or locked version |
|---|---|
| Pathwarden server image | `sha256:fa8984e64c8c2188fa6b5ebc49c38cfaf86e47300ba1d9374a1299ba52d9746b` |
| Native device CLI (`pathward`), SHA-256 | `7d0ab2496f2845e79f01d6a68c62f904384ee1ce7dc603c6b5378ee11950cef0` |
| Operator CLI (`pathwardctl`), SHA-256 | `9ef802a76c0f37a08605f968d6fcf2377a92af291c3fa0f3a409cf6d253b5a94` |
| Browser/IdP and HA storage | Chromium/Selenium `4.27.0-20241127`, Keycloak `26.8.2`, PostgreSQL `16.6`, Python `3.12.8-slim`; `test/okta/images.lock` SHA-256 `e05f03bad03e65abf8c143b0c87e5e157b6148f0d2ef914ace47e5a2d6d8ecb0` |
| Inventory fixture | `@api-emulator/okta` `0.2.2`, `api-emulator` `0.9.0`; local image `sha256:879fe2ea76e9b54af32ee5740aaa5947b356b116ca17ed76efd97e35b41331ef` |
| SCIM client fixture | `scim2-client` `0.14.1`, `scim2-tester` `0.6.5`; local image `sha256:a22356f6daeb266b3d4b940f4e879926d91244e2b4fa44783340667e038945bb` |
| Stateful HTTPS management oracle | `test/okta/management/fixture.py` SHA-256 `64372358a7fed9e93d0a806c44885acaea26aad50be75996f5db92fbdb7c4241`; its control interface counts HTTP requests and records provider-side edge changes independently of Pathwarden |
| Service and restart lanes | In-process Pathwarden memory backend; file-backed SQLite for reopen/durability (`sqlx-sqlite` `0.8.6`, `libsqlite3-sys` `0.30.1`) |

## What this does not qualify

A01–A03 and A05–A07 have separate tenant variants: real app setup, issuer claims and MFA, SCIM delivery, management scopes, inherited assignments, propagation and cleanup need a dedicated authorized **non-production** Okta organization. A04 is a local recovery contract. Synthetic failure and recovery times do not measure Okta propagation or imply a production SLA. A fixture journal cannot establish the state of a tenant.
