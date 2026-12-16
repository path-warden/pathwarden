<!-- doc: reference -->
# connector command reference

Generated from the command-line parser by `DOCS_BLESS=1 cargo test -p pw-connector-bin cli_reference_is_current`; do not edit by hand.

Every command also accepts `-h` and `--help`, which print the same usage that this page shows.

## connector

pathwarden machine identity agent

```text
Usage: connector [OPTIONS] [COMMAND]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--config` | `CONFIG` | no | - | - | Path to a YAML config file (the source of truth; CLI flags below override individual fields) |
| `--proxy-addr` | `PROXY_ADDR` | no | - | - | Proxy address (host:port). Overrides config `proxy_addr` |
| `--ca` | `CA` | no | - | `PATHWARD_ROOT_CA` | Root CA PEM file used to verify the proxy before enrollment |
| `--token` | `TOKEN` | no | - | `PATHWARD_JOIN_TOKEN` | Join token (secret — never read from the config file) |
| `--bot-name` | `BOT_NAME` | no | - | - | Bot identity to join as. Overrides config `bot_name` |
| `--dest-dir` | `DEST_DIR` | no | - | - | Directory to write credentials into. Overrides config `destination_dir` |
| `--app` | `APPS` | no | - | - | App to serve, as `name:role1,role2` (repeatable). Any given replace config `apps` |
| `--renew-secs` | `RENEW_SECS` | no | - | - | Renewal interval in seconds. Overrides config `renew_secs` |
| `--resilient-sessions` | `RESILIENT_SESSIONS` | no | - | - | Keep unaffected application sessions available while another application retries Possible values: `true`, `false`. |
| `--forward` | `FORWARDS` | no | - | - | Local forward as `app=host:port` (repeatable). Binds a local plain-TCP listener and bridges each connection through the cluster (proxy-app) using that app's issued certificate, so a service in front of the connector reaches the relay-hosted resource with no TLS awareness. Any given replace config `forwards` |
| `--proxy-sni` | `PROXY_SNI` | no | - | - | SNI to present to the proxy on the forward path. Overrides config `proxy_sni` |
| `--once` | - | no | - | - | Run a single join+save then exit (for testing) |

| Subcommand | Description |
|---|---|
| `workload` | Opt-in Kubernetes workload bot enrollment; leaves the legacy TCP join untouched |

## connector workload

Opt-in Kubernetes workload bot enrollment; leaves the legacy TCP join untouched

```text
Usage: connector workload [OPTIONS]
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--config` | `CONFIG` | no | - | - | - |
| `--proxy-addr` | `PROXY_ADDR` | no | - | - | - |
| `--ca` | `CA` | no | - | - | - |
| `--dest-dir` | `DEST_DIR` | no | - | - | - |
| `--binding` | `BINDING` | no | - | - | - |
| `--join-token-file` | `JOIN_TOKEN_FILE` | no | - | - | - |
| `--issue-token-file` | `ISSUE_TOKEN_FILE` | no | - | - | - |
| `--once` | - | no | - | - | - |

