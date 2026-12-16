<!-- doc: reference -->
# pathwardctl command reference

Generated from the command-line parser by `DOCS_BLESS=1 cargo test -p pathwardctl cli_reference_is_current`; do not edit by hand.

Every command also accepts `-h` and `--help`, which print the same usage that this page shows.

## pathwardctl

pathwarden admin CLI

```text
Usage: pathwardctl [OPTIONS] <COMMAND>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--proxy-addr` | `PROXY_ADDR` | no | `127.0.0.1:443` | `PATHWARDCTL_PROXY_ADDR` | Proxy address (host:port) — the mTLS ingress the admin CLI reaches the cluster through |
| `--cert` | `CERT` | no | - | `PATHWARDCTL_CERT` | Path to the admin certificate PEM. Required for every command except a dry-run `import` |
| `--key` | `KEY` | no | - | `PATHWARDCTL_KEY` | Path to the admin private key PEM |
| `--trust` | `TRUST` | no | - | `PATHWARDCTL_TRUST` | Private trust enrollment JSON (finite signed views + independently enrolled recovery credential) |

| Subcommand | Description |
|---|---|
| `sso` | Manage versioned SSO candidates without changing file-owned connectors |
| `okta` | Enroll a disabled Okta integration or manage its inactive candidate |
| `lock` | Manage locks |
| `ca` | Certificate authority operations |
| `audit` | Search the audit log |
| `pathway` | Administer Pathways across all owners |
| `federation` | Trusted-cluster (federation) operations |
| `role` | Manage RBAC roles |
| `relay` | Provision relays (mint a join token + generate config YAML) |
| `database` | Manage database resource definitions |
| `upgrade` | Manage agent/service auto-upgrades (advertise versions, register signed artifacts) |
| `workload` | Administer native workload identities, issuer bots and public trust diagnostics |
| `import` | Import configuration from another access system. Dry-run by default; use `--apply` to create the mapped roles (specs/teleport-import) |
| `release` | Sign or verify a release artifact with a detached ES256 signature (offline; reuses the cluster upgrade-signing format). Used by the release build to publish tamper-evident binaries (specs/supply-chain-hardening) |

## pathwardctl sso

Manage versioned SSO candidates without changing file-owned connectors

```text
Usage: pathwardctl sso <COMMAND>
```

| Subcommand | Description |
|---|---|
| `schema` | Print this CLI's versioned JSON Schema without connecting to a cluster |
| `status` | - |
| `plan` | Compare local intent to the current draft, without returning server configuration |
| `draft` | Stage an inactive native connector or a versioned SAML YAML resource |
| `metadata` | Print the public SP metadata XML for this exact, inactive SAML candidate |
| `test` | Print a one-use browser handoff; sign in as the same operator to complete the real callback |
| `publish` | - |
| `rollback` | - |
| `disable` | - |
| `delete` | Delete a managed draft/publication; preserves default and last ready routes |

## pathwardctl sso schema

Print this CLI's versioned JSON Schema without connecting to a cluster

```text
Usage: pathwardctl sso schema
```

## pathwardctl sso status

```text
Usage: pathwardctl sso status <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |

## pathwardctl sso plan

Compare local intent to the current draft, without returning server configuration

```text
Usage: pathwardctl sso plan --file <FILE> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--file` | `FILE` | yes | - | - | - |

## pathwardctl sso draft

Stage an inactive native connector or a versioned SAML YAML resource

```text
Usage: pathwardctl sso draft --expected-revision <EXPECTED_REVISION> --file <FILE> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--file` | `FILE` | yes | - | - | - |

## pathwardctl sso metadata

Print the public SP metadata XML for this exact, inactive SAML candidate

```text
Usage: pathwardctl sso metadata --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |

## pathwardctl sso test

Print a one-use browser handoff; sign in as the same operator to complete the real callback

```text
Usage: pathwardctl sso test --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION> --web-url <WEB_URL> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |
| `--web-url` | `WEB_URL` | yes | - | - | - |

## pathwardctl sso publish

```text
Usage: pathwardctl sso publish [OPTIONS] --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |
| `--make-default` | - | no | - | - | Set the cluster default in the same transaction as activation |
| `--expected-pointer-revision` | `EXPECTED_POINTER_REVISION` | no | - | - | Required to replace an existing default. Obtain it from status |
| `--tested-by` | `TESTED_BY` | no | - | - | Operator whose completed browser test must match this candidate |

## pathwardctl sso rollback

```text
Usage: pathwardctl sso rollback [OPTIONS] --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |
| `--make-default` | - | no | - | - | Set the cluster default in the same transaction as activation |
| `--expected-pointer-revision` | `EXPECTED_POINTER_REVISION` | no | - | - | Required to replace an existing default. Obtain it from status |

## pathwardctl sso disable

```text
Usage: pathwardctl sso disable --expected-revision <EXPECTED_REVISION> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl sso delete

Delete a managed draft/publication; preserves default and last ready routes

```text
Usage: pathwardctl sso delete --expected-revision <EXPECTED_REVISION> <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl okta

Enroll a disabled Okta integration or manage its inactive candidate

```text
Usage: pathwardctl okta <COMMAND>
```

| Subcommand | Description |
|---|---|
| `enroll` | Create a new disabled, login-only integration. Cannot retarget an existing one |
| `status` | Get the accepted integration, candidate and active revisions (no credential references) |
| `lifecycle` | - |
| `workforce` | Arm immutable workforce login before first publication, or add private pull |
| `scan` | Reconcile assigned users and their current org status |
| `reactivate` | Authorize fresh access for one exact denial; never restore old credentials |
| `draft` | Save an inactive candidate; does not test or publish it |
| `test` | Start a real browser candidate test. The server binds the transaction to this actor/revision |
| `publish` | Publish a tested candidate as the active connector revision |
| `rollback` | Roll back to a previously tested active revision |
| `default` | Make the currently active revision the cluster default |
| `refresh` | Refresh the secret-free Okta catalog from the enrolled organization |
| `policy` | List or mutate governance rules |
| `review` | Inspect or decide pending access reviews |
| `portal` | Discover eligible apps, request access, or launch an assigned app |
| `writes` | Preview, confirm, or reconcile one exact governed app/group edge |

## pathwardctl okta enroll

Create a new disabled, login-only integration. Cannot retarget an existing one

```text
Usage: pathwardctl okta enroll [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --org-id <ORG_ID> --org-origin <ORG_ORIGIN> --workforce-app-id <WORKFORCE_APP_ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--org-id` | `ORG_ID` | yes | - | - | - |
| `--org-origin` | `ORG_ORIGIN` | yes | - | - | - |
| `--workforce-app-id` | `WORKFORCE_APP_ID` | yes | - | - | - |
| `--publish-step-up-connector` | `PUBLISH_STEP_UP_CONNECTOR` | no | - | - | Separate trusted connector required for candidate publication |
| `--operation-id` | `OPERATION_ID` | no | - | - | Optional UUID to reuse for this exact request |

## pathwardctl okta status

Get the accepted integration, candidate and active revisions (no credential references)

```text
Usage: pathwardctl okta status --tenant <TENANT> --integration <INTEGRATION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |

## pathwardctl okta lifecycle

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> <COMMAND>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |

| Subcommand | Description |
|---|---|
| `status` | Read lifecycle state using a revision-fenced governance request |
| `pause` | Pause Okta lifecycle processing |
| `drain` | Drain one exact assignment edge before disabling |
| `resolve-references` | Explicitly detach retained nested governance references while paused; never implicit |
| `disable` | Explicitly disable the integration |
| `reenroll` | Re-enroll using immutable organization identity and workforce app inputs |

## pathwardctl okta lifecycle status

Read lifecycle state using a revision-fenced governance request

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> status [OPTIONS] --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--details` | - | no | - | - | - |

## pathwardctl okta lifecycle pause

Pause Okta lifecycle processing

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> pause --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl okta lifecycle drain

Drain one exact assignment edge before disabling

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> drain --expected-revision <EXPECTED_REVISION> --kind <KIND> --id <ID> --upstream-id <UPSTREAM_ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--kind` | `KIND` | yes | - | - | Possible values: `app`, `group`. |
| `--id` | `ID` | yes | - | - | - |
| `--upstream-id` | `UPSTREAM_ID` | yes | - | - | - |

## pathwardctl okta lifecycle resolve-references

Explicitly detach retained nested governance references while paused; never implicit

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> resolve-references --expected-revision <EXPECTED_REVISION> --expected-policy-version <EXPECTED_POLICY_VERSION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--expected-policy-version` | `EXPECTED_POLICY_VERSION` | yes | - | - | Policy version from the redacted lifecycle status |

## pathwardctl okta lifecycle disable

Explicitly disable the integration

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> disable --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl okta lifecycle reenroll

Re-enroll using immutable organization identity and workforce app inputs

```text
Usage: pathwardctl okta lifecycle --tenant <TENANT> --integration <INTEGRATION> reenroll --expected-revision <EXPECTED_REVISION> --org-id <ORG_ID> --org-origin <ORG_ORIGIN> --workforce-app-id <WORKFORCE_APP_ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--org-id` | `ORG_ID` | yes | - | - | - |
| `--org-origin` | `ORG_ORIGIN` | yes | - | - | - |
| `--workforce-app-id` | `WORKFORCE_APP_ID` | yes | - | - | - |

## pathwardctl okta workforce

Arm immutable workforce login before first publication, or add private pull

```text
Usage: pathwardctl okta workforce [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--pull` | - | no | - | - | Enable the deployment-registered, read-only org reader |

## pathwardctl okta scan

Reconcile assigned users and their current org status

```text
Usage: pathwardctl okta scan --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl okta reactivate

Authorize fresh access for one exact denial; never restore old credentials

```text
Usage: pathwardctl okta reactivate --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> --upstream-id <UPSTREAM_ID> --denial-generation <DENIAL_GENERATION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--upstream-id` | `UPSTREAM_ID` | yes | - | - | - |
| `--denial-generation` | `DENIAL_GENERATION` | yes | - | - | - |

## pathwardctl okta draft

Save an inactive candidate; does not test or publish it

```text
Usage: pathwardctl okta draft [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> --file <FILE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--file` | `FILE` | yes | - | - | - |
| `--operation-id` | `OPERATION_ID` | no | - | - | - |

## pathwardctl okta test

Start a real browser candidate test. The server binds the transaction to this actor/revision

```text
Usage: pathwardctl okta test --tenant <TENANT> --integration <INTEGRATION> --web-url <WEB_URL> --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--web-url` | `WEB_URL` | yes | - | - | HTTPS web proxy base URL used for the browser handoff |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |

## pathwardctl okta publish

Publish a tested candidate as the active connector revision

```text
Usage: pathwardctl okta publish [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |
| `--operation-id` | `OPERATION_ID` | no | - | - | - |

## pathwardctl okta rollback

Roll back to a previously tested active revision

```text
Usage: pathwardctl okta rollback [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> --candidate-revision <CANDIDATE_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--candidate-revision` | `CANDIDATE_REVISION` | yes | - | - | - |
| `--operation-id` | `OPERATION_ID` | no | - | - | - |

## pathwardctl okta default

Make the currently active revision the cluster default

```text
Usage: pathwardctl okta default [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--clear` | - | no | - | - | Clear the cluster default instead of selecting this integration |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--expected-pointer-revision` | `EXPECTED_POINTER_REVISION` | no | - | - | - |
| `--operation-id` | `OPERATION_ID` | no | - | - | - |

## pathwardctl okta refresh

Refresh the secret-free Okta catalog from the enrolled organization

```text
Usage: pathwardctl okta refresh --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl okta policy

List or mutate governance rules

```text
Usage: pathwardctl okta policy [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> <OP>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<OP>` | - | yes | - | - | Possible values: `read`, `preview`, `apply`, `import`, `owners`, `hierarchy`, `set-children`, `create-rule`, `update-rule`, `delete-rule`. |
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--file` | `FILE` | no | - | - | Complete ruleset or individual rule JSON input |
| `--kind` | `KIND` | no | - | - | - |
| `--id` | `ID` | no | - | - | - |
| `--priority` | `PRIORITY` | no | - | - | Stable priority key for an individual update or delete |
| `--expected-version` | `EXPECTED_VERSION` | no | - | - | - |
| `--catalog-version` | `CATALOG_VERSION` | no | - | - | - |
| `--dry-run` | - | no | - | - | Preview an individual rule operation without persisting it |

## pathwardctl okta review

Inspect or decide pending access reviews

```text
Usage: pathwardctl okta review [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> <OP>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<OP>` | - | yes | - | - | Possible values: `pending`, `approved`, `members`, `decide`, `certify`, `remove`. |
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--kind` | `KIND` | no | - | - | - |
| `--id` | `ID` | no | - | - | - |
| `--upstream-id` | `UPSTREAM_ID` | no | - | - | - |
| `--approve` | `APPROVE` | no | - | - | Possible values: `true`, `false`. |
| `--reason` | `REASON` | no | - | - | - |
| `--expected-version` | `EXPECTED_VERSION` | no | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |

## pathwardctl okta portal

Discover eligible apps, request access, or launch an assigned app

```text
Usage: pathwardctl okta portal [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> --upstream-id <UPSTREAM_ID> <OP>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<OP>` | - | yes | - | - | Possible values: `discover`, `request`, `launch`, `withdraw`. |
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--upstream-id` | `UPSTREAM_ID` | yes | - | - | - |
| `--kind` | `KIND` | no | - | - | - |
| `--id` | `ID` | no | - | - | - |
| `--reason` | `REASON` | no | - | - | - |
| `--expected-version` | `EXPECTED_VERSION` | no | - | - | - |
| `--expires-at` | `EXPIRES_AT` | no | - | - | - |

## pathwardctl okta writes

Preview, confirm, or reconcile one exact governed app/group edge

```text
Usage: pathwardctl okta writes [OPTIONS] --tenant <TENANT> --integration <INTEGRATION> --expected-revision <EXPECTED_REVISION> --kind <KIND> --id <ID> --upstream-id <UPSTREAM_ID> <OP>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<OP>` | - | yes | - | - | Possible values: `preview`, `confirm`, `reconcile`. |
| `--tenant` | `TENANT` | yes | - | - | - |
| `--integration` | `INTEGRATION` | yes | - | - | - |
| `--expected-revision` | `EXPECTED_REVISION` | yes | - | - | - |
| `--kind` | `KIND` | yes | - | - | Possible values: `app`, `group`. |
| `--id` | `ID` | yes | - | - | - |
| `--upstream-id` | `UPSTREAM_ID` | yes | - | - | - |
| `--preview-id` | `PREVIEW_ID` | no | - | - | Required for confirm; must be copied from the immediately preceding preview |

## pathwardctl lock

Manage locks

```text
Usage: pathwardctl lock <COMMAND>
```

| Subcommand | Description |
|---|---|
| `create` | Lock a user (blocks new access and, once wired, revokes sessions) |
| `delete` | Remove a lock |

## pathwardctl lock create

Lock a user (blocks new access and, once wired, revokes sessions)

```text
Usage: pathwardctl lock create [OPTIONS] --user <USER>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--user` | `USER` | yes | - | - | - |
| `--reason` | `REASON` | no | `""` | - | - |

## pathwardctl lock delete

Remove a lock

```text
Usage: pathwardctl lock delete --user <USER>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--user` | `USER` | yes | - | - | - |

## pathwardctl ca

Certificate authority operations

```text
Usage: pathwardctl ca <COMMAND>
```

| Subcommand | Description |
|---|---|
| `status` | Show durable CA rotation status (tls \| ssh \| jwt) |
| `rotate` | Rotate a CA (tls \| ssh \| jwt) |

## pathwardctl ca status

Show durable CA rotation status (tls \| ssh \| jwt)

```text
Usage: pathwardctl ca status [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--ca-type` | `CA_TYPE` | no | `tls` | - | - |

## pathwardctl ca rotate

Rotate a CA (tls \| ssh \| jwt)

```text
Usage: pathwardctl ca rotate [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--ca-type` | `CA_TYPE` | no | `tls` | - | - |

## pathwardctl audit

Search the audit log

```text
Usage: pathwardctl audit [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--kind` | `KIND` | no | - | - | Filter by event type (e.g. cert.issued) |
| `--limit` | `LIMIT` | no | `50` | - | Maximum number of events |

## pathwardctl pathway

Administer Pathways across all owners

```text
Usage: pathwardctl pathway <COMMAND>
```

| Subcommand | Description |
|---|---|
| `list` | List every Pathway (all owners) |
| `delete` | Delete any Pathway by id |

## pathwardctl pathway list

List every Pathway (all owners)

```text
Usage: pathwardctl pathway list
```

## pathwardctl pathway delete

Delete any Pathway by id

```text
Usage: pathwardctl pathway delete <ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<ID>` | - | yes | - | - | - |

## pathwardctl federation

Trusted-cluster (federation) operations

```text
Usage: pathwardctl federation <COMMAND>
```

| Subcommand | Description |
|---|---|
| `token` | Mint a single-use trusted-cluster join token (printed once). Run on the ROOT |
| `ls` | List connected remote (leaf) clusters. Run on the ROOT |
| `rm` | Revoke a remote (leaf) cluster. Run on the ROOT |
| `join` | Establish trust with a root (performs the join handshake). Run on the LEAF |
| `trusted` | List the roots this cluster trusts. Run on the LEAF |
| `untrust` | Remove trust in a root. Run on the LEAF |

## pathwardctl federation token

Mint a single-use trusted-cluster join token (printed once). Run on the ROOT

```text
Usage: pathwardctl federation token [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--ttl-secs` | `TTL_SECS` | no | `3600` | - | - |

## pathwardctl federation ls

List connected remote (leaf) clusters. Run on the ROOT

```text
Usage: pathwardctl federation ls
```

## pathwardctl federation rm

Revoke a remote (leaf) cluster. Run on the ROOT

```text
Usage: pathwardctl federation rm <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |

## pathwardctl federation join

Establish trust with a root (performs the join handshake). Run on the LEAF

```text
Usage: pathwardctl federation join [OPTIONS] --name <NAME> --root-addr <ROOT_ADDR> --tunnel-addr <TUNNEL_ADDR> --root-ca-file <FILE> --root-recovery-ca-file <FILE> --token <TOKEN>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | Local name for the root |
| `--root-addr` | `ROOT_ADDR` | yes | - | - | Root proxy/auth address (host:port) |
| `--tunnel-addr` | `TUNNEL_ADDR` | yes | - | - | Root tunnel address (host:port) |
| `--root-ca-file` | `FILE` | yes | - | - | PEM file containing the root's normal TLS CA |
| `--root-recovery-ca-file` | `FILE` | yes | - | - | PEM file containing the root's independent recovery CA |
| `--token` | `TOKEN` | yes | - | - | Single-use join token minted by the root |
| `--map` | `MAPS` | no | - | - | Role mapping `remote=local1,local2` (repeatable) |

## pathwardctl federation trusted

List the roots this cluster trusts. Run on the LEAF

```text
Usage: pathwardctl federation trusted
```

## pathwardctl federation untrust

Remove trust in a root. Run on the LEAF

```text
Usage: pathwardctl federation untrust <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |

## pathwardctl role

Manage RBAC roles

```text
Usage: pathwardctl role <COMMAND>
```

| Subcommand | Description |
|---|---|
| `create` | Create an editable role from a complete native JSON file, or a name and simple allow rules |
| `ls` | List roles |
| `rm` | Delete an editable role |

## pathwardctl role create

Create an editable role from a complete native JSON file, or a name and simple allow rules

```text
Usage: pathwardctl role create [OPTIONS] [NAME]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | no | - | - | Role name for the allow-only shorthand |
| `--file` | `FILE` | no | - | - | One native role object (allow, deny, selectors and session policy). Not a Teleport export |
| `--allow` | `ALLOW` | no | - | - | - |

## pathwardctl role ls

List roles

```text
Usage: pathwardctl role ls
```

## pathwardctl role rm

Delete an editable role

```text
Usage: pathwardctl role rm <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `<NAME>` | - | yes | - | - | - |

## pathwardctl relay

Provision relays (mint a join token + generate config YAML)

```text
Usage: pathwardctl relay <COMMAND>
```

| Subcommand | Description |
|---|---|
| `create` | Provision a relay: stores it in the cluster, mints a single-use join token, and prints the generated YAML + token (the token is shown once). Uses the same core as the web console |
| `ls` | List stored relay definitions |

## pathwardctl relay create

Provision a relay: stores it in the cluster, mints a single-use join token, and prints the generated YAML + token (the token is shown once). Uses the same core as the web console

```text
Usage: pathwardctl relay create [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--config` | `PATH` | no | - | - | Relay YAML used as the authoritative node and application definition |
| `--node-name` | `NODE_NAME` | no | - | - | Relay node name. Required unless `--config` is supplied |
| `--role` | `ROLES` | no | - | - | Roles to grant the relay; repeatable and/or comma-separated (e.g. `--role node,app`) |
| `--app` | `APPS` | no | - | - | Advertised app as `name=uri`, repeatable. Required unless `--config` is supplied |
| `--ttl-secs` | `TTL_SECS` | no | `3600` | - | Join-token validity in seconds (default 1h; range 300..=604800) |

## pathwardctl relay ls

List stored relay definitions

```text
Usage: pathwardctl relay ls
```

## pathwardctl database

Manage database resource definitions

```text
Usage: pathwardctl database <COMMAND>
```

| Subcommand | Description |
|---|---|
| `create` | Create a database resource from a strict YAML document |
| `update` | Replace a database resource using the revision returned by `database ls` |
| `disable` | Disable a database resource using the revision returned by `database ls` |
| `rm` | Delete a database resource using the revision returned by `database ls` |
| `ls` | List database resource definitions and their current revisions |

## pathwardctl database create

Create a database resource from a strict YAML document

```text
Usage: pathwardctl database create --file <FILE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--file` | `FILE` | yes | - | - | - |

## pathwardctl database update

Replace a database resource using the revision returned by `database ls`

```text
Usage: pathwardctl database update --name <NAME> --revision <REVISION> --file <FILE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--revision` | `REVISION` | yes | - | - | - |
| `--file` | `FILE` | yes | - | - | - |

## pathwardctl database disable

Disable a database resource using the revision returned by `database ls`

```text
Usage: pathwardctl database disable --name <NAME> --revision <REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--revision` | `REVISION` | yes | - | - | - |

## pathwardctl database rm

Delete a database resource using the revision returned by `database ls`

```text
Usage: pathwardctl database rm --name <NAME> --revision <REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--revision` | `REVISION` | yes | - | - | - |

## pathwardctl database ls

List database resource definitions and their current revisions

```text
Usage: pathwardctl database ls
```

## pathwardctl upgrade

Manage agent/service auto-upgrades (advertise versions, register signed artifacts)

```text
Usage: pathwardctl upgrade <COMMAND>
```

| Subcommand | Description |
|---|---|
| `set-version` | Advertise the approved target version for an agent kind (e.g. relay, connector) |
| `register` | Register a cluster-signed upgrade artifact from a file |
| `get-version` | Print the advertised target version for a kind |
| `check` | Agent decision check: given the current version, report whether an upgrade is available and verify the artifact's cluster signature (exercises the full agent decide+verify path) |

## pathwardctl upgrade set-version

Advertise the approved target version for an agent kind (e.g. relay, connector)

```text
Usage: pathwardctl upgrade set-version --kind <KIND> --version <VERSION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--kind` | `KIND` | yes | - | - | - |
| `--version` | `VERSION` | yes | - | - | - |

## pathwardctl upgrade register

Register a cluster-signed upgrade artifact from a file

```text
Usage: pathwardctl upgrade register --kind <KIND> --version <VERSION> --file <FILE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--kind` | `KIND` | yes | - | - | - |
| `--version` | `VERSION` | yes | - | - | - |
| `--file` | `FILE` | yes | - | - | Path to the artifact binary |

## pathwardctl upgrade get-version

Print the advertised target version for a kind

```text
Usage: pathwardctl upgrade get-version --kind <KIND>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--kind` | `KIND` | yes | - | - | - |

## pathwardctl upgrade check

Agent decision check: given the current version, report whether an upgrade is available and verify the artifact's cluster signature (exercises the full agent decide+verify path)

```text
Usage: pathwardctl upgrade check --kind <KIND> --current <CURRENT>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--kind` | `KIND` | yes | - | - | - |
| `--current` | `CURRENT` | yes | - | - | - |

## pathwardctl workload

Administer native workload identities, issuer bots and public trust diagnostics

```text
Usage: pathwardctl workload <COMMAND>
```

| Subcommand | Description |
|---|---|
| `identity` | Apply a workload identity definition from JSON or YAML. Updates require the current revision |
| `bot` | Manage issuer bot enrollment records |
| `bundle` | Export the public SPIFFE workload trust bundle (never private signer material) |
| `diagnostics` | Inspect issuer signer, expiry and freshness state |
| `preflight` | Run migration preflight without contacting Auth |

## pathwardctl workload identity

Apply a workload identity definition from JSON or YAML. Updates require the current revision

```text
Usage: pathwardctl workload identity <COMMAND>
```

| Subcommand | Description |
|---|---|
| `apply` | - |
| `inspect` | - |
| `ls` | - |
| `rm` | - |

## pathwardctl workload identity apply

```text
Usage: pathwardctl workload identity apply [OPTIONS] --file <FILE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--file` | `FILE` | yes | - | - | - |
| `--revision` | `REVISION` | no | - | - | Revision returned by inspect/list. Required for replacement and prevents stale writes |

## pathwardctl workload identity inspect

```text
Usage: pathwardctl workload identity inspect --name <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |

## pathwardctl workload identity ls

```text
Usage: pathwardctl workload identity ls
```

## pathwardctl workload identity rm

```text
Usage: pathwardctl workload identity rm --name <NAME> --revision <REVISION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--revision` | `REVISION` | yes | - | - | - |

## pathwardctl workload bot

Manage issuer bot enrollment records

```text
Usage: pathwardctl workload bot <COMMAND>
```

| Subcommand | Description |
|---|---|
| `provision` | - |
| `inspect` | - |
| `lock` | - |
| `revoke` | Revoke one enrolled instance permanently; replacement requires a fresh pod |
| `reenroll` | - |

## pathwardctl workload bot provision

```text
Usage: pathwardctl workload bot provision [OPTIONS] --name <NAME> --binding <BINDING>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--role` | `ROLES` | no | - | - | - |
| `--binding` | `BINDING` | yes | - | - | - |

## pathwardctl workload bot inspect

```text
Usage: pathwardctl workload bot inspect --name <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |

## pathwardctl workload bot lock

```text
Usage: pathwardctl workload bot lock [OPTIONS] --name <NAME>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--reason` | `REASON` | no | - | - | - |

## pathwardctl workload bot revoke

Revoke one enrolled instance permanently; replacement requires a fresh pod

```text
Usage: pathwardctl workload bot revoke --name <NAME> --binding <BINDING> --instance-id <INSTANCE_ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--binding` | `BINDING` | yes | - | - | - |
| `--instance-id` | `INSTANCE_ID` | yes | - | - | - |

## pathwardctl workload bot reenroll

```text
Usage: pathwardctl workload bot reenroll --name <NAME> --binding <BINDING> --instance-id <INSTANCE_ID>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--name` | `NAME` | yes | - | - | - |
| `--binding` | `BINDING` | yes | - | - | - |
| `--instance-id` | `INSTANCE_ID` | yes | - | - | - |

## pathwardctl workload bundle

Export the public SPIFFE workload trust bundle (never private signer material)

```text
Usage: pathwardctl workload bundle --domain <DOMAIN>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--domain` | `DOMAIN` | yes | - | - | - |

## pathwardctl workload diagnostics

Inspect issuer signer, expiry and freshness state

```text
Usage: pathwardctl workload diagnostics <COMMAND>
```

| Subcommand | Description |
|---|---|
| `signer` | - |
| `expiry` | - |
| `freshness` | - |
| `audit` | Match an exact ID or revision in the newest 256 events of one indexed workload event kind |

## pathwardctl workload diagnostics signer

```text
Usage: pathwardctl workload diagnostics signer --domain <DOMAIN>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--domain` | `DOMAIN` | yes | - | - | - |

## pathwardctl workload diagnostics expiry

```text
Usage: pathwardctl workload diagnostics expiry --domain <DOMAIN>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--domain` | `DOMAIN` | yes | - | - | - |

## pathwardctl workload diagnostics freshness

```text
Usage: pathwardctl workload diagnostics freshness
```

## pathwardctl workload diagnostics audit

Match an exact ID or revision in the newest 256 events of one indexed workload event kind

```text
Usage: pathwardctl workload diagnostics audit [OPTIONS] --correlation <CORRELATION>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--correlation` | `CORRELATION` | yes | - | - | - |
| `--kind` | `KIND` | no | `workload.bot.claim` | - | - |

## pathwardctl workload preflight

Run migration preflight without contacting Auth

```text
Usage: pathwardctl workload preflight --file <FILE>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--file` | `FILE` | yes | - | - | - |

## pathwardctl import

Import configuration from another access system. Dry-run by default; use `--apply` to create the mapped roles (specs/teleport-import)

```text
Usage: pathwardctl import [OPTIONS] --from-teleport <FROM_TELEPORT>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--from-teleport` | `FROM_TELEPORT` | yes | - | - | Path to a Teleport resource export (`tctl get roles,users,nodes`), or `-` for stdin |
| `--apply` | - | no | - | - | Create the mapped roles via the admin API. Without this, only the plan is printed |

## pathwardctl release

Sign or verify a release artifact with a detached ES256 signature (offline; reuses the cluster upgrade-signing format). Used by the release build to publish tamper-evident binaries (specs/supply-chain-hardening)

```text
Usage: pathwardctl release <COMMAND>
```

| Subcommand | Description |
|---|---|
| `sign` | Sign an artifact, printing its detached ES256 signature to stdout |
| `verify` | Verify an artifact against a detached signature and the release public key. Fails closed |

## pathwardctl release sign

Sign an artifact, printing its detached ES256 signature to stdout

```text
Usage: pathwardctl release sign --artifact <ARTIFACT> --key <KEY>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--artifact` | `ARTIFACT` | yes | - | - | Path to the artifact (release binary) to sign |
| `--key` | `KEY` | yes | - | - | Path to the ES256 release **private** key PEM |

## pathwardctl release verify

Verify an artifact against a detached signature and the release public key. Fails closed

```text
Usage: pathwardctl release verify --artifact <ARTIFACT> --signature <SIGNATURE> --pubkey <PUBKEY>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--artifact` | `ARTIFACT` | yes | - | - | Path to the artifact to verify |
| `--signature` | `SIGNATURE` | yes | - | - | The detached signature string produced by `release sign` |
| `--pubkey` | `PUBKEY` | yes | - | - | Path to the ES256 release **public** key PEM |

