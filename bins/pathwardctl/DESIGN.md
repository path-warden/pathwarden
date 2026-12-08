# pathwardctl — Design

## Purpose
`pathwardctl` is the pathwarden administrator CLI. It is run by cluster admins to
perform privileged operations against the Auth Service: locking/unlocking users,
rotating certificate authorities, searching the audit log, administering Pathways
and trusted-cluster (federation) trust, and managing RBAC roles. It authenticates
with an admin certificate (typically the one written by the server's
`PATHWARD_BOOTSTRAP_ADMIN_DIR` bootstrap) presented as an HTTP bearer token.

## CLI / Configuration
Built with `clap` (derive). Top-level `Cli`:

| Flag / Env | Default | Meaning |
| --- | --- | --- |
| `--auth-addr <host:port>` | `127.0.0.1:3025` | Auth service address |
| `--cert <path>` (env `PATHWARDCTL_CERT`) | (required) | Path to the admin certificate PEM |

The base URL is `http://{auth_addr}/auth/v1`. The connection is plain HTTP —
intended for a trusted network or the proxy's `pathward-auth` tunnel.

Subcommands (`Command`):

- `lock` — manage locks (`LockAction`):
  - `lock create --user <user> [--reason <reason>]` — `reason` defaults to empty.
    `POST /locks` with `{"target": user, "reason": reason}`.
  - `lock delete --user <user>` — `DELETE /locks/{user}`.
- `ca` — CA operations (`CaAction`):
  - `ca rotate [--ca-type <tls|ssh|jwt>]` — `ca_type` defaults to `tls`.
    `POST /ca/rotate` with `{"ca_type": ca_type}`.
- `audit [--kind <event-type>] [--limit <n>]` — `limit` defaults to `50`; `kind`
  is optional (e.g. `cert.issued`). `GET /audit?limit=…[&kind=…]`; prints the raw
  response body.
- `pathway` — administer Pathways across all owners (`PathwayAction`). Unlike the
  end-user `pathward pathway` commands, these are admin-scoped and operate over
  every owner's Pathways:
  - `pathway list` — `GET /pathways`; prints the raw response body (every
    Pathway, all owners).
  - `pathway delete <ID>` — `DELETE /pathways/{id}` for any Pathway by id;
    prints `deleted pathway <id>`.
- `federation` — trusted-cluster (federation) operations (`FederationAction`):
  root-side `token`/`ls`/`rm` and leaf-side `join`/`trusted`/`untrust` against the
  `/federation/*` endpoints (`--map remote=local1,local2` parsed by `parse_role_map`).
- `role` — manage RBAC roles (`RoleAction`), the command-line equivalent of the
  admin console's role CRUD:
  - `role create <name> --allow <rule>…` — each `--allow` is
    `resource[,resource]:action[,action]` (repeatable, e.g. `--allow app:read`).
    `parse_allow_rules` builds the allow-rule JSON; `POST /roles` with
    `{"name", "allow": […]}`; prints `created role <name>`.
  - `role ls` — `GET /roles`; prints the raw response body.
  - `role rm <name>` — `DELETE /roles/{name}`; prints `deleted role <name>`.

- `okta policy` — inspect or edit the complete Okta governance ruleset:
  `okta policy read --tenant T --integration I --expected-revision R` reads the
  current version and catalog observation; `preview` and `apply` retain the
  existing whole-ruleset `--file` JSON workflow.
  Individual rule operations use a rule JSON object (`priority`, `matcher`,
  `label`, `owners`, `requesters`, and optional `kind` of `app` or `group`):
  `create-rule --file rule.json`, `update-rule --priority P --file rule.json`,
  and `delete-rule --priority P`. Each requires `--expected-version V` and
  `--catalog-version C`; add `--dry-run` to request a read-only, target-scoped
  impact preview. The command sent to `/governance/policy` is respectively
  `create_rule`, `update_rule`, or `delete_rule`, with the rule fields and
  version fences in the command envelope.

## Architecture & Implementation
`main()` runs `run().await`, printing the returned message on success or
`error: …` to stderr on failure, mapping to `ExitCode::SUCCESS`/`FAILURE`.

`run()`:
1. Parses `Cli`.
2. `read_bearer(&cli.cert)` reads the PEM file, converts it to DER via
   `pw_ca::pem_to_der`, base64-encodes the DER, and formats
   `Authorization: Bearer <base64(DER)>`. The admin's TLS client certificate is
   thus carried as a bearer credential rather than via mutual TLS.
3. Builds a `reqwest::Client` and the `http://{auth_addr}/auth/v1` base.
4. Dispatches the subcommand, constructing the request (method, path, JSON body,
   query params, and the `authorization` header) and calling `send`.

`send(req)` issues the request and inspects the status:
- 2xx → returns the body text.
- 403 → `Error::access_denied(body)`.
- 401 → `Error::unauthenticated(body)`.
- otherwise → `Error::internal("status …: …")`.

`lock`/`ca` commands return a synthesized confirmation string (`"locked alice"`,
`"rotated tls CA"`); `audit` returns the server's raw body so the operator sees
the matched events directly. `pathway list`/`role ls`/`federation ls` likewise
return the server's raw body (the full listing), while mutating commands
(`pathway delete`, `role create`/`rm`, federation join/rm/untrust) return a
synthesized confirmation.

`parse_allow_rules` (for `role create`) splits each `--allow` spec on a single
colon into resources and actions (each comma-separated), rejecting a spec without
exactly one colon (a second colon would forward a bogus action to the server) or
with an empty resource/action list, and requires at least one rule. Resource/action
names pass through verbatim (snake_case); the server's serde enums reject invalid
ones.

## Key Design Decisions & Rationale
- **Cert-as-bearer-token.** Rather than configuring mutual TLS in `reqwest`, the
  admin cert DER is base64-encoded into an `Authorization: Bearer` header. This
  matches the Auth Service's bearer-cert verification path and keeps the client
  trivial; it relies on the transport being trusted (loopback or the proxy
  tunnel) since the cert travels in a header over plain HTTP.
- **Thin, stateless CLI.** All policy/authorization lives server-side; the CLI
  only formats requests and surfaces status-coded errors. This keeps admin logic
  centralized and auditable.
- **Status-specific error mapping.** 401/403 are distinguished from generic
  failures so operators immediately see whether they were rejected for
  authentication vs. authorization vs. a server error.
- **Env-overridable cert path.** `PATHWARDCTL_CERT` lets the cert location be set
  in the environment (e.g. CI/e2e) without passing `--cert` each invocation.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs` (Error/Result), `pw-ca` (`pem_to_der`). External: `clap`
(derive + env), `reqwest`, `tokio`, `base64`, `serde_json`.

## Testing
Unit tests cover the argument parsers: `parse_allow_rules` (single/multi
resource+action, multiple rules, and rejection of no-colon / empty-part /
multi-colon specs) and `parse_role_map`. Smoke-tested live via `test/e2e.sh`:
after the server boots with a bootstrap admin dir, the script runs `pathwardctl
--auth-addr $AUTH --cert $WORK/admin/admin-cert.pem` to lock a user (asserts
`locked alice`) and to rotate the CA (asserts exit 0). The `role create` workflow
is also exercised by the `roleSetup` Job during `deploy/scripts/integration.sh setup`;
connector app-certificate readiness and correlated traffic prove the role
is effective. Correctness of the underlying lock/CA/audit/role operations is
covered by the Auth Service and `pw-ca` tests.

## relay subcommand (specs/resources-console)

`pathwardctl relay create --node-name <n> --role <r,...> --app <name=uri> [--ttl-secs N]` provisions a
relay via `POST /auth/v1/relays` and prints the generated YAML + one-time join token; `relay ls` lists
stored relay definitions. This is the CLI half of the unified relay-provisioning core (`pw-adminops`);
the web console drives the same core via `POST /admin/v1/relays`. `parse_app` (`name=uri`) has unit
tests mirroring `parse_role_map`/`parse_allow_rules`. The existing `federation token` command now
prints the enriched response (token + root coordinates) with no invocation change.
