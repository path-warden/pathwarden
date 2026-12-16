<!-- doc: guide -->
# pathwardctl for operators

The everyday operator tasks: provisioning relays, managing roles and locks, rotating authorities and searching audit events.

## How it works

`pathwardctl` reaches the cluster over the same mutually authenticated TLS ingress everything else uses. It is not an HTTP client you can substitute `curl` for: the connection requires the cluster's ALPN protocol and your client certificate.

Every command except a dry-run import needs four things, which you can supply as flags or environment variables:

| Flag | Variable | Meaning |
|---|---|---|
| `--proxy-addr` | `PATHWARDCTL_PROXY_ADDR` | The cluster's `host:port` |
| `--cert` | `PATHWARDCTL_CERT` | Your administrator certificate |
| `--key` | `PATHWARDCTL_KEY` | Your administrator private key |
| `--trust` | `PATHWARDCTL_TRUST` | The signed trust enrolment document |

All four come from one login and belong together. Mixing files from different logins does not work.

`pathwardctl` and the admin console share their command cores, so the same operation authorizes identically through either, and each emits its own audit events.

## Prerequisites

- An administrator credential from [Log in](log-in.md).
- The four values above set in your environment.

```sh
export PATHWARDCTL_PROXY_ADDR=access.example.test:443
export PATHWARDCTL_CERT="$HOME/.pathward/keys/pathwarden/tls-cert.pem"
export PATHWARDCTL_KEY="$HOME/.pathward/keys/pathwarden/tls-key.pem"
```

Then the trust document:

```sh
export PATHWARDCTL_TRUST="$HOME/.pathward/keys/pathwarden/trust.json"
```

## Step 1 Manage roles

List what exists, create from a complete role document, and remove:

```sh
pathwardctl role ls
pathwardctl role create --file role.json
```

`role create` has a shorthand for simple allow rules and a `--file` form for a complete document. Anything with denies, selectors or a session policy needs `--file`. An export from another access system is not a valid input.

```sh
pathwardctl role rm management-read
```

Removing a role changes what will be issued next. It does not end sessions already issued.

## Step 2 Provision relays

Enrol a relay from the exact configuration it will run, and list what is registered:

```sh
pathwardctl relay create --config relay.yaml --role node,app
pathwardctl relay ls
```

The token in the output is single-use and scoped. Keep it out of values files, shell history and version control, and read the configuration back from its source of truth rather than from a working copy.

## Step 3 Apply and remove locks

A lock ends access now, rather than at expiry:

```sh
pathwardctl lock create --user alice --reason "offboarding ticket 1234"
```

The lock commits first, then waits for audit acceptance and, for each covered live connection, proof that work actually stopped. Missing proof returns an administrative error and **does not undo the lock**. End of file is not proof.

```sh
pathwardctl lock delete --user alice
```

## Step 4 Rotate authorities

Check state before rotating, and rotate one type at a time:

```sh
pathwardctl ca status --ca-type tls
pathwardctl ca rotate --ca-type tls
```

The types are `tls`, `ssh` and `jwt`, rotated independently. Rotation retains the previous public key through a grace period; rotating again inside that window strands credentials still relying on the retired key. [Certificate authority rotation](../installation/operations/ca-rotation.md) covers the full procedure.

## Step 5 Search audit events

```sh
pathwardctl audit --kind cert.issued --limit 20
```

`--kind` matches the event type exactly, and the default limit is 50. Run without `--kind` first and read the type names from the results rather than guessing them.

## Verify

Operator commands are only meaningful if an unauthorized caller is actually refused.

### Allowed

A protected read succeeds with your credential:

```sh
pathwardctl role ls
```

An empty list on a fresh cluster is a valid result and still proves the request was authorized.

### Denied

The same request with no certificate is refused:

```sh
env -u PATHWARDCTL_CERT -u PATHWARDCTL_KEY pathwardctl role ls
```

It fails rather than returning an empty list. Without this check, a successful `role ls` could mean the endpoint is unauthenticated rather than that your credential was accepted.

Confirm the bounded case too: a non-administrator identity holding a read-only role can run `role ls` but is refused `role rm`, which shows the grant is bounded by action rather than only by resource.

## Troubleshooting

**Every command fails with a credential error.** Check all four values point at the same profile directory from one login.

**A command works in the console but not the CLI.** They share command cores, so this is a credential or address problem rather than a difference in authorization.

**`role create` rejects a file.** The schema is a native role object: `resources` and `actions` are arrays, `labels` is a map. The shorthand and `--file` accept different things.

**`relay create` output has no token.** Read the token field from the JSON rather than the whole document, and store it as a secret before it reaches a file you keep.

**`lock create` returns an administrative error.** A covered connection could not be confirmed stopped. The lock is still in place; investigate the connection rather than reapplying the lock.

**`audit --kind` returns nothing.** The filter is exact. Search unfiltered first and copy a type name from the output.

**`curl` cannot reach the admin API.** It is not a supported substitute. The connection needs the cluster's ALPN protocol and your client certificate.

## Next steps

- [Use the admin console](admin-console.md) — the same operations in the browser.
- [pathwardctl reference](../reference/cli/pathwardctl.md) — the complete generated command reference.
- [Troubleshooting](troubleshooting.md).
