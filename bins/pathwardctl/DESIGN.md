# pathwardctl — Design

## Purpose
`pathwardctl` is the pathwarden administrator CLI. It is run by cluster admins to
perform privileged operations against the Auth Service: locking/unlocking users,
rotating certificate authorities, and searching the audit log. It authenticates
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
the matched events directly. `pathway list` likewise returns the server's raw
body (the full cross-owner Pathway listing), while `pathway delete` returns a
synthesized `"deleted pathway <id>"` confirmation.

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
Smoke-tested live via `test/e2e.sh`: after the server boots with a bootstrap
admin dir, the script runs `pathwardctl --auth-addr $AUTH --cert
$WORK/admin/admin-cert.pem` to lock a user (asserts `locked alice`) and to rotate
the CA (asserts exit 0). There are no in-binary unit tests; correctness of the
underlying lock/CA/audit operations is covered by the Auth Service and `pw-ca`
tests.
